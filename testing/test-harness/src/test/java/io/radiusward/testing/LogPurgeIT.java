/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.cluster.node.ClusterNode;
import io.radiusward.cluster.node.LogPurgeConfig;
import io.radiusward.tools.radclient.LoadGenerator;
import java.io.IOException;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * ADR 0014 in a real cluster with 4 MiB archive segments and a 1 s purge interval: after two snapshots every
 * member's log starts beyond 0 (bounded by the second-latest snapshot), and a member stopped before a purge
 * catches up again afterwards.
 */
@Epic("Cluster")
@Feature("Log purge")
@Link(name = "ADR 0014", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0014-log-purge.md")
class LogPurgeIT {

    private static final Pattern LOG_START = Pattern.compile("\"logStart\":(\\d+)");

    @TempDir
    Path dir;

    @Test
    void logIsPurgedAndAStoppedMemberStillCatchesUp() throws Exception {
        try (LocalCluster cluster = LocalCluster.builder(dir.toFile())
                .members(3)
                .radiusServers(2)
                .purge( // from the first start: the log recording keeps the segment length it was created with
                        new LogPurgeConfig(true, false, 4 << 20, Duration.ofSeconds(1)))
                .start()) {
            cluster.awaitLeader();
            cluster.awaitServersConnected();

            load(cluster, 0);
            snapshot(cluster, 1);
            load(cluster, 100_000);
            snapshot(cluster, 2);
            load(cluster, 200_000);
            try {
                Await.until(Duration.ofSeconds(60), "every member purged", () -> {
                    for (int i = 0; i < 3; i++) {
                        if (logStart(cluster.node(i)) <= 0) {
                            return false;
                        }
                    }
                    return true;
                });
            } catch (AssertionError e) {
                for (int i = 0; i < 3; i++) {
                    System.out.println(
                            "member " + i + " state: " + cluster.node(i).stateJson());
                }
                throw e;
            }
            for (int i = 0; i < 3; i++) {
                System.out.println("member " + i + " after purge: "
                        + section(cluster.node(i).stateJson(), "\"logPurge\":"));
            }

            // a member that misses the next purge must still catch up from the others' logs
            int follower = (cluster.awaitLeader().config().nodeId() + 1) % 3;
            cluster.stopNode(follower);
            load(cluster, 300_000);
            snapshot(cluster, 3);
            load(cluster, 400_000);
            snapshot(cluster, 4);
            ClusterNode running = cluster.awaitLeader();
            Await.until( // a purge while the follower is away, held back by its position: the others keep its log
                    Duration.ofSeconds(30),
                    "a purge bounded by the member that is away",
                    () -> running.stateJson().contains("\"boundedBy\":\"slowest member\""));
            cluster.startNode(follower);
            cluster.awaitConverged();
            assertThat(cluster.node(follower).stats().applied())
                    .isEqualTo(cluster.awaitLeader().stats().applied());

            // Why a purge keeps the snapshot an exporter would load (ADR 0014, the correction): the recording log
            // still lists a purged snapshot, and the archive refuses it. An exporter that picked it could not start.
            ClusterNode leader = cluster.awaitLeader();
            java.io.File clusterDir = new java.io.File(leader.config().dataDir(), "cluster");
            long[] oldest = {-1, Long.MAX_VALUE};
            long[] latest = {-1, -1};
            try (io.aeron.cluster.RecordingLog log = new io.aeron.cluster.RecordingLog(clusterDir, false)) {
                for (io.aeron.cluster.RecordingLog.Entry e : log.entries()) {
                    if (e.isValid && e.type == io.aeron.cluster.RecordingLog.ENTRY_TYPE_SNAPSHOT && e.serviceId == 0) {
                        if (e.logPosition < oldest[1]) {
                            oldest[0] = e.recordingId;
                            oldest[1] = e.logPosition;
                        }
                        if (e.logPosition > latest[1]) {
                            latest[0] = e.recordingId;
                            latest[1] = e.logPosition;
                        }
                    }
                }
            }
            assertThat(oldest[0])
                    .as("the first snapshot is still listed")
                    .isNotNegative()
                    .isNotEqualTo(latest[0]);
            try (io.aeron.Aeron aeron = io.aeron.Aeron.connect(new io.aeron.Aeron.Context()
                            .aeronDirectoryName(leader.config().aeronDir()));
                    io.aeron.archive.client.AeronArchive archive = io.aeron.archive.client.AeronArchive.connect(
                            new io.aeron.archive.client.AeronArchive.Context()
                                    .aeron(aeron)
                                    .controlRequestChannel("aeron:ipc?term-length=64k")
                                    .controlRequestStreamId(
                                            io.aeron.archive.client.AeronArchive.Configuration.localControlStreamId())
                                    .controlResponseChannel("aeron:ipc?term-length=64k"))) {
                assertThat(archive.getStopPosition(latest[0]))
                        .as("the latest snapshot is there")
                        .isPositive();
                Await.until(Duration.ofSeconds(30), "the first snapshot's recording purged", () -> {
                    try {
                        archive.getStopPosition(oldest[0]);
                        return false;
                    } catch (io.aeron.archive.client.ArchiveException e) {
                        return true;
                    }
                });
            }
        }
    }

    static long logStart(ClusterNode node) {
        Matcher m = LOG_START.matcher(node.stateJson());
        return m.find() ? Long.parseLong(m.group(1)) : 0;
    }

    static void snapshot(LocalCluster cluster, int expected) {
        ClusterNode leader = cluster.awaitLeader();
        Await.until(Duration.ofSeconds(10), "snapshot requested", leader::requestSnapshot);
        Await.until(
                Duration.ofSeconds(30),
                "snapshot " + expected,
                () -> leader.stats().snapshots() >= expected);
    }

    static void load(LocalCluster cluster, int firstSession) {
        Reports.step("load: 3000 sessions from session " + firstSession, () -> runLoad(cluster, firstSession));
    }

    private static void runLoad(LocalCluster cluster, int firstSession) {
        try {
            LoadGenerator.Result result = new LoadGenerator(
                            LoadGenerator.Settings.builder(
                                            List.of(
                                                    new InetSocketAddress(
                                                            "127.0.0.1",
                                                            cluster.radiusServer(0)
                                                                    .radiusPort()),
                                                    new InetSocketAddress(
                                                            "127.0.0.1",
                                                            cluster.radiusServer(1)
                                                                    .radiusPort())),
                                            FakeNas.SECRET)
                                    .nas(10)
                                    .sessions(3000)
                                    .rate(3000)
                                    .duration(Duration.ofSeconds(6))
                                    .interim(Duration.ofSeconds(1))
                                    .timeout(Duration.ofSeconds(3))
                                    .retries(4)
                                    .retryOtherServer(true)
                                    .stopAtEnd(true)
                                    .firstSession(firstSession)
                                    .build(),
                            new PrintStream(System.out))
                    .run();
            Reports.attach("radclient load", result.toString());
            if (result.failed() > 0) {
                cluster.radiusServers()
                        .forEach(g -> System.out.println("RADIUS server after failed load: " + g.stateJson()));
            }
            assertThat(result.failed()).isZero();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** The JSON object after {@code key} in {@code json} (diagnostic output). */
    private static String section(String json, String key) {
        int at = json.indexOf(key);
        if (at < 0) {
            return json;
        }
        int end = json.indexOf('}', at);
        return json.substring(at + key.length(), end < 0 ? json.length() : end + 1);
    }
}

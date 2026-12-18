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
import io.radiusward.cluster.service.AccountingStateMachine;
import io.radiusward.exporter.ExportConfig;
import io.radiusward.exporter.SinkConfig;
import io.radiusward.tools.radclient.LoadGenerator;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Many sessions reaching the idle timeout at once (a site gone dark, a cluster down for longer than the timeout): the
 * sweep closes at most {@link AccountingStateMachine#SWEEP_MAX_IDLE} of them at a time and sweeps again soon, and the
 * exporter's batches stay bounded. Before, one sweep closed them all and the exporter took every closure into one
 * batch: with 2M sessions, 720,000 rows filled a member's 256 MiB heap, then the next exporting member's.
 */
@Epic("Export")
@Feature("Mass expiry")
@Link(
        name = "ADR 0072",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0072-bounded-sweep.md")
class MassExpiryIT {

    private static final int SESSIONS = 25_000;
    private static final int BATCH_ROWS = 2_000;

    @TempDir
    Path dir;

    @Test
    void aMassExpiryIsClosedInBoundedSweepsAndBatches() throws Exception {
        FaultySink.reset();
        try (LocalCluster cluster = LocalCluster.builder(dir.toFile())
                .members(1)
                .radiusServers(1)
                // every session goes idle before the first sweep, so that sweep finds all of them
                .settings(AccountingStateMachine.Settings.defaults(SESSIONS + 1_000)
                        .withIdleTimeoutMs(5_000))
                .sweepInterval(Duration.ofSeconds(10))
                // members report the state version they run with the purge check, here every second
                .purge(new io.radiusward.cluster.node.LogPurgeConfig(true, false, 128 << 20, Duration.ofSeconds(1)))
                .export(id -> new ExportConfig(
                        List.of(new SinkConfig(
                                "faulty",
                                "faulty",
                                true,
                                0,
                                Duration.ofHours(4).toMillis(),
                                false,
                                BATCH_ROWS,
                                100,
                                2000,
                                Map.of("mode", "sessions"))),
                        null,
                        null))
                .start()) {
            ClusterNode node = cluster.awaitLeader();
            cluster.awaitServersConnected();
            // the bounded sweep is state version 9: wait until the cluster applies it (the log needs a recording)
            try (FakeNas nas = new FakeNas()) {
                nas.ack(cluster.radiusServer(0).radiusPort(), AccountingRequest.request(1, 1, "first", 0));
            }
            Await.until(
                    Duration.ofSeconds(30),
                    "state version 9 active",
                    () -> node.stats().activeVersion() >= 9);
            LoadGenerator.Result result = new LoadGenerator(
                            LoadGenerator.Settings.builder(
                                            List.of(new InetSocketAddress(
                                                    "127.0.0.1",
                                                    cluster.radiusServer(0).radiusPort())),
                                            FakeNas.SECRET)
                                    .nas(10)
                                    .sessions(SESSIONS)
                                    .rate(10_000)
                                    .duration(Duration.ofSeconds(3))
                                    .interim(Duration.ofHours(1))
                                    .timeout(Duration.ofSeconds(3))
                                    .retries(4)
                                    .stopAtEnd(false)
                                    .build(),
                            new PrintStream(System.out))
                    .run();
            assertThat(result.failed()).isZero();
            // the sessions started: the generator sends as many Starts as it can in its 3 s, fewer than SESSIONS
            // on a busy machine (each acknowledged request is a Start of its own session, interims being an hour
            // away); enough for several batches is all the test needs
            long started = result.acked();
            assertThat(started).as("sessions started: several batches' worth").isGreaterThan(5L * BATCH_ROWS);

            // the exporter falls behind until every sweep is in the log, then reads them as a backlog: one poll
            // would take all their closures into one batch if it did not stop at a full batch
            Await.until(
                    Duration.ofSeconds(30),
                    "every session exported as started",
                    () -> FaultySink.written.get() >= started);
            FaultySink.hold = true;
            Await.until(
                    Duration.ofSeconds(60),
                    "every session closed in the cluster",
                    () -> node.stats().activeSessions() == 0);
            // no accounting after the sweeps: the lag still counts their closures, which the sink has not written
            assertThat(exportLag(node))
                    .as("export lag with %d closures unwritten", started)
                    .isPositive();
            FaultySink.hold = false;

            Await.until(
                    Duration.ofSeconds(60),
                    "every session closed by the idle timeout and exported",
                    () -> FaultySink.idleClosed.get() == started + 1); // and the first one
            assertThat(node.stats().activeSessions()).as("no session left").isZero();
            System.out.printf("%d sessions expired; largest batch %d rows%n", started, FaultySink.largestBatch.get());
            Await.until(Duration.ofSeconds(30), "export lag 0 once all is written", () -> exportLag(node) == 0);
            assertThat(FaultySink.largestBatch.get())
                    .as("one batch: its rows, and at most one more sweep's closures")
                    .isLessThanOrEqualTo(BATCH_ROWS + AccountingStateMachine.SWEEP_MAX_IDLE);
        }
    }

    /** The exporting member's {@code radiusward_export_lag_bytes}. */
    private static long exportLag(ClusterNode node) {
        return node.metrics()
                .lines()
                .filter(l -> l.startsWith("radiusward_export_lag_bytes{"))
                .mapToLong(l -> (long) Double.parseDouble(l.substring(l.lastIndexOf(' ') + 1)))
                .sum();
    }
}

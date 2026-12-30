/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import static org.assertj.core.api.Assertions.assertThat;

import io.aeron.Aeron;
import io.aeron.archive.client.AeronArchive;
import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.cluster.node.ClusterNode;
import io.radiusward.cluster.service.AccountingStateMachine;
import io.radiusward.cluster.service.Outcomes;
import io.radiusward.cluster.service.SessionStore;
import io.radiusward.exporter.ClusterLogReader;
import io.radiusward.exporter.StateMachineReplica;
import io.radiusward.tools.radclient.LoadGenerator;
import java.io.File;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * P3.1 spike: the exporter reads a member's committed log from its local archive and replays it through a
 * second state machine, across a leader failover, on every member. A replica that keeps all a member keeps must end with
 * the cluster's digest; the exporter's own, which leaves users and session identities out (ADR 0036), has a digest of its
 * own from state version 6 on and must end with the same sessions, from a snapshot and from position 0.
 */
@Epic("Export")
@Feature("Log replica")
@Link(name = "ADR 0017", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0017-exporter.md")
class LogReplicaSpikeIT {

    @TempDir
    Path dir;

    @Test
    void replicaMatchesTheClusterOnEveryMember() throws Exception {
        try (LocalCluster cluster = LocalCluster.start(dir.toFile(), 3, 2)) {
            cluster.awaitLeader();
            cluster.awaitServersConnected();
            Await.until(
                    Duration.ofSeconds(30),
                    "the newest state version, as a running cluster has it",
                    () -> cluster.awaitLeader().stats().activeVersion() == AccountingStateMachine.STATE_VERSION);
            load(cluster, 4000, Duration.ofSeconds(8), 0);
            ClusterNode leader = cluster.awaitLeader();
            assertThat(leader.requestSnapshot()).isTrue();
            Await.until(Duration.ofSeconds(30), "snapshot", () -> leader.stats().snapshots() >= 1);

            int killed = leader.config().nodeId();
            ClusterNode follower = cluster.node((killed + 1) % 3);
            LiveTail tail = new LiveTail(follower);
            Thread tailing = new Thread(tail, "live-tail");
            tailing.start();
            LoadGenerator generator = generator(cluster, 4000, Duration.ofSeconds(10), 100_000);
            CompletableFuture<LoadGenerator.Result> second = CompletableFuture.supplyAsync(() -> run(generator));
            Await.until(Duration.ofSeconds(30), "the load under way", () -> generator.acknowledgedSoFar() >= 8000);
            assertThat(second).as("the fault comes under load, not after it").isNotDone();
            cluster.stopNode(killed);
            second.join();
            cluster.startNode(killed);
            cluster.awaitLeader();
            cluster.awaitConverged();
            tail.stop = true;
            tailing.join();
            System.out.printf(
                    "live tail on node %d through the failover: %d polls, %d replay restarts, %d past commit, "
                            + "digest %x / cluster %x%n",
                    follower.config().nodeId(),
                    tail.polls,
                    tail.reopens,
                    tail.pastCommit,
                    tail.digest,
                    follower.stats().digest());
            assertThat(tail.error).isNull();
            assertThat(tail.pastCommit).as("reads beyond the commit position").isZero();
            assertThat(tail.digest).isEqualTo(follower.stats().digest());

            for (int id = 0; id < 3; id++) {
                ClusterNode node = cluster.node(id);
                Replayed whole = replay(node, false, true, 7_101_000 + id * 10);
                assertThat(whole.digest)
                        .as("node %d replica digest", id)
                        .isEqualTo(node.stats().digest());
                assertThat(whole.machineApplied).isEqualTo(node.stats().applied());
                assertThat(whole.sessions).as("sessions to compare").isPositive();
                for (boolean fromSnapshot : new boolean[] {true, false}) {
                    Replayed r = replay(node, fromSnapshot, false, 7_101_000 + id * 10 + (fromSnapshot ? 1 : 2));
                    System.out.printf(
                            "node %d %s: started at %d, read %d commands (%d applied) up to %d in %d ms "
                                    + "(%.0f commands/s), %d sessions, fingerprint %x / %x%n",
                            id,
                            fromSnapshot ? "from snapshot" : "from 0",
                            r.startPosition,
                            r.commands,
                            r.applied,
                            r.endPosition,
                            r.millis,
                            r.commands * 1000.0 / Math.max(1, r.millis),
                            r.sessions,
                            r.fingerprint,
                            whole.fingerprint);
                    assertThat(r.sessions).as("node %d sessions", id).isEqualTo(whole.sessions);
                    assertThat(r.fingerprint)
                            .as("node %d: every session as the member has it", id)
                            .isEqualTo(whole.fingerprint);
                    assertThat(r.machineApplied).isEqualTo(node.stats().applied());
                }
            }
        }
    }

    /** Follows a member's log while the cluster fails over, checking the commit bound on every poll. */
    private static final class LiveTail implements Runnable {
        private final ClusterNode node;
        volatile boolean stop;
        volatile Throwable error;
        long polls;
        long pastCommit;
        long reopens;
        long digest;

        LiveTail(ClusterNode node) {
            this.node = node;
        }

        @Override
        public void run() {
            File clusterDir = new File(node.config().dataDir(), "cluster");
            try (Aeron aeron = Aeron.connect(
                            new Aeron.Context().aeronDirectoryName(node.config().aeronDir()));
                    AeronArchive archive = connect(aeron);
                    ClusterLogReader reader = new ClusterLogReader(aeron, archive, clusterDir, 7_102_001)) {
                StateMachineReplica replica =
                        StateMachineReplica.empty(node.config().serviceSettings(), null);
                replica.machine().memberState(true); // all a member keeps, to compare digests
                reader.open(0);
                long deadline = Long.MAX_VALUE;
                while (true) {
                    reader.poll(replica, 256);
                    if (stop && deadline == Long.MAX_VALUE) {
                        deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos();
                    }
                    if (System.nanoTime() > deadline) {
                        throw new IllegalStateException(
                                "live tail stuck at " + reader.position() + ", commit " + reader.commitPosition());
                    }
                    polls++;
                    if (reader.position() > reader.commitPosition()) {
                        pastCommit++;
                    }
                    if (stop && reader.position() >= reader.commitPosition()) {
                        break;
                    }
                    Thread.onSpinWait();
                }
                digest = replica.machine().digest();
                reopens = reader.reopens();
            } catch (Throwable t) {
                error = t;
                t.printStackTrace();
            }
        }
    }

    private static AeronArchive connect(Aeron aeron) {
        return AeronArchive.connect(new AeronArchive.Context()
                .aeron(aeron)
                .controlRequestChannel("aeron:ipc?term-length=64k")
                .controlRequestStreamId(AeronArchive.Configuration.localControlStreamId())
                .controlResponseChannel("aeron:ipc?term-length=64k"));
    }

    private record Replayed(
            long startPosition,
            long endPosition,
            long commands,
            long applied,
            long machineApplied,
            long digest,
            int sessions,
            long fingerprint,
            long millis) {}

    /** What the exporter writes of every session, whatever slot it is in; without users and identities. */
    private static long fingerprint(SessionStore store) {
        long sum = 0;
        for (int slot = 0; slot < store.highWater(); slot++) {
            if (store.state(slot) == SessionStore.FREE) {
                continue;
            }
            long h = 1;
            for (long field : new long[] {
                store.keyHi(slot),
                store.keyLo(slot),
                store.nasId(slot),
                store.state(slot),
                store.statusType(slot),
                store.flags(slot),
                store.sessionTime(slot),
                store.eventTimestamp(slot),
                store.inputOctets(slot),
                store.outputOctets(slot),
                store.startKey(slot),
                store.lastSeen(slot),
                store.idleMinutes(slot),
                store.tombstoneUntil(slot)
            }) {
                h = Long.rotateLeft((h ^ field) * 0x9E3779B97F4A7C15L, 29);
            }
            sum += h;
        }
        return sum;
    }

    private static Replayed replay(ClusterNode node, boolean fromSnapshot, boolean memberState, int streamId) {
        File clusterDir = new File(node.config().dataDir(), "cluster");
        AccountingStateMachine.Settings settings = node.config().serviceSettings();
        long[] counts = new long[2];
        StateMachineReplica.OutcomeListener listener = (position, timestamp, outcome, applier) -> {
            counts[0]++;
            if (outcome == Outcomes.APPLIED) {
                counts[1]++;
            }
        };
        try (Aeron aeron = Aeron.connect(
                        new Aeron.Context().aeronDirectoryName(node.config().aeronDir()));
                AeronArchive archive = connect(aeron);
                ClusterLogReader reader = new ClusterLogReader(aeron, archive, clusterDir, streamId)) {
            long target = reader.commitPosition();
            long started = System.nanoTime();
            StateMachineReplica replica = fromSnapshot
                    ? StateMachineReplica.fromSnapshot(
                            aeron, archive, clusterDir, target, settings, streamId + 100, listener)
                    : StateMachineReplica.empty(settings, listener);
            if (memberState) {
                replica.machine().memberState(true);
            }
            long startPosition = replica.position();
            reader.open(startPosition);
            long deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos();
            while (replica.position() < target && reader.position() < target) {
                if (reader.poll(replica, 256) == 0) {
                    assertThat(System.nanoTime())
                            .as("replay reached the commit position")
                            .isLessThan(deadline);
                    Thread.onSpinWait();
                }
                assertThat(reader.position()).isLessThanOrEqualTo(reader.commitPosition());
            }
            long millis = (System.nanoTime() - started) / 1_000_000;
            return new Replayed(
                    startPosition,
                    reader.position(),
                    counts[0],
                    counts[1],
                    replica.machine().applied(),
                    replica.machine().digest(),
                    replica.machine().store().size(),
                    fingerprint(replica.machine().store()),
                    millis);
        }
    }

    /** The load, built but not running: a test reads its progress while it runs. */
    private static LoadGenerator generator(LocalCluster cluster, int rate, Duration duration, int firstSession) {
        return new LoadGenerator(
                LoadGenerator.Settings.builder(
                                List.of(
                                        new InetSocketAddress(
                                                "127.0.0.1",
                                                cluster.radiusServer(0).radiusPort()),
                                        new InetSocketAddress(
                                                "127.0.0.1",
                                                cluster.radiusServer(1).radiusPort())),
                                FakeNas.SECRET)
                        .nas(10)
                        .sessions(rate)
                        .rate(rate)
                        .duration(duration)
                        .interim(Duration.ofSeconds(1))
                        .timeout(Duration.ofSeconds(3))
                        .retries(4)
                        .retryOtherServer(true)
                        .stopAtEnd(true)
                        .firstSession(firstSession)
                        .build(),
                new PrintStream(System.out));
    }

    private static LoadGenerator.Result run(LoadGenerator generator) {
        try {
            return generator.run();
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private static LoadGenerator.Result load(LocalCluster cluster, int rate, Duration duration, int firstSession) {
        return run(generator(cluster, rate, duration, firstSession));
    }
}

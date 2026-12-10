/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.linux;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.testcontainers.containers.Container.ExecResult;

/**
 * A mass expiry at the small profile's limits (ADR 0072): 2M sessions opened within about three minutes and then left
 * alone, as when a site goes dark, reach a 4-minute idle timeout together, with the exporter writing every closure to
 * PostgreSQL. Members limited to 1 GiB and one CPU with their 256 MiB heap. Before the bounded sweep, one sweep closed
 * hundreds of thousands of them at once and the exporting member ran out of heap, then the next one that took the
 * lease. Now nothing may stop or be OOM-killed, unreclaimable memory stays below the limit, and PostgreSQL ends with
 * every session closed.
 */
@Epic("Fault injection")
@Feature("Mass expiry")
@Link(
        name = "ADR 0072",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0072-bounded-sweep.md")
class IdleExpiryIT {

    private static final int GENERATORS = 8;
    private static final int SESSIONS_EACH = 250_000;
    private static final int SESSIONS = GENERATORS * SESSIONS_EACH;
    private static final int RATE_EACH = 1_500; // 12,000 Accounting-Starts/s: every session open in about 170 s

    @Test
    void twoMillionSessionsExpireTogetherWithoutAMemberFailing() {
        Results results = new Results("idle expiry");
        try {
            try (ContainerCluster cluster = new ContainerCluster(
                    "idle-expiry",
                    ContainerCluster.Options.defaults().postgres(true).env("RADIUSWARD_SERVICE_IDLE_TIMEOUT", "4m"))) {
                cluster.start();
                List<ContainerCluster.Member> all = new ArrayList<>(cluster.nodes());
                all.addAll(cluster.radiusServers());
                Map<String, Long> maxUnreclaimable = new HashMap<>();
                AtomicBoolean running = new AtomicBoolean(true);
                CompletableFuture<Void> sampler = CompletableFuture.runAsync(() -> {
                    while (running.get()) {
                        for (ContainerCluster.Member m : all) {
                            if (cluster.running(m)) {
                                maxUnreclaimable.merge(
                                        m.name(), cluster.memory(m).unreclaimable(), Math::max);
                            }
                        }
                        ContainerCluster.sleep(2_000);
                    }
                });

                // Accounting-Starts only: no interim within the run, no Stop, so every session goes idle
                // all generators at once on their own threads: the common pool has only a few on a CI runner, and
                // generators taking turns would open the sessions too slowly for them to expire together
                java.util.concurrent.ExecutorService generators =
                        java.util.concurrent.Executors.newFixedThreadPool(GENERATORS);
                List<CompletableFuture<ExecResult>> loads = new ArrayList<>();
                for (int g = 0; g < GENERATORS; g++) {
                    int first = g * SESSIONS_EACH;
                    loads.add(CompletableFuture.supplyAsync(
                            () -> cluster.radiusward(
                                    "radclient",
                                    "load",
                                    "--server",
                                    ContainerCluster.SERVERS,
                                    "--secret",
                                    ContainerCluster.SECRET,
                                    "--retry-other-server",
                                    "--nas",
                                    "100",
                                    "--sessions",
                                    Integer.toString(SESSIONS_EACH),
                                    "--first-session",
                                    Integer.toString(first),
                                    "--rate",
                                    Integer.toString(RATE_EACH),
                                    "--duration",
                                    "175s",
                                    "--interim",
                                    "900s",
                                    "--no-stop"),
                            generators));
                }
                long acked = 0;
                for (CompletableFuture<ExecResult> load : loads) {
                    ExecResult r = load.join();
                    results.line(r.getStdout()
                            .lines()
                            .filter(l -> l.startsWith("load:"))
                            .findFirst()
                            .orElse(r.getStdout() + r.getStderr()));
                    LoadResult result = LoadResult.parse(r.getStdout());
                    assertThat(result.failed())
                            .as("every Start sent is acknowledged")
                            .isZero();
                    assertThat(result.acked()).isEqualTo(result.sent());
                    acked += result.acked();
                }
                generators.shutdown();
                // a generator on a busy runner may send a few of its Starts too late for its window: the sessions
                // that opened are the ones that must expire, and they must be nearly all of them
                long opened = acked;
                assertThat(opened).as("sessions opened").isGreaterThanOrEqualTo(SESSIONS * 99L / 100);
                results.line("idle expiry: " + opened + " sessions opened");
                ContainerCluster.Member leader = cluster.awaitLeader(Duration.ofSeconds(30));
                assertThat(Long.parseLong(cluster.state(leader).get("activeSessions")))
                        .as("all open before the first expires")
                        .isEqualTo(opened);

                // the idle timeout passes; sweeps close them in steps of 10,000
                long deadline = System.nanoTime() + Duration.ofMinutes(10).toNanos();
                long active;
                do {
                    ContainerCluster.sleep(10_000);
                    leader = cluster.awaitLeader(Duration.ofSeconds(30));
                    active = Long.parseLong(cluster.state(leader).get("activeSessions"));
                    results.line("idle expiry: " + active + " sessions still active");
                } while (active > 0 && System.nanoTime() < deadline);
                assertThat(active)
                        .as("every session closed by the idle timeout")
                        .isZero();
                // the export lag counts up to the last accounting entry, and the sweeps' closures come after it: wait
                // for
                // PostgreSQL itself (in Compose, 47,000 closures were still on their way when the lag already read 0)
                cluster.awaitExportCaughtUp("pg", Duration.ofMinutes(5));
                long closed = 0;
                long pgDeadline = System.nanoTime() + Duration.ofMinutes(3).toNanos();
                while (System.nanoTime() < pgDeadline) {
                    closed = Long.parseLong(
                            cluster.psql("SELECT count(*) FROM accounting_session WHERE stopped_at IS NOT NULL"));
                    if (closed == opened) {
                        break;
                    }
                    results.line("idle expiry: " + closed + " sessions closed in PostgreSQL");
                    ContainerCluster.sleep(5_000);
                }
                running.set(false);
                sampler.join();

                for (ContainerCluster.Member m : all) {
                    ContainerCluster.Memory mem = cluster.memory(m);
                    results.printf(
                            "%s: max unreclaimable %d MiB; now %s%n",
                            m.name(), maxUnreclaimable.get(m.name()) >> 20, mem);
                    assertThat(cluster.oomKilled(m))
                            .as(m.name() + " OOM-killed")
                            .isFalse();
                    assertThat(cluster.running(m))
                            .as(m.name() + " running (a heap OutOfMemoryError exits the JVM)")
                            .isTrue();
                    assertThat(maxUnreclaimable.get(m.name()))
                            .as(m.name() + " heap + native + /dev/shm")
                            .isLessThan(mem.limit());
                }
                Map<String, String> state = cluster.state(leader);
                results.line("idle expiry: leader " + state);
                assertThat(Integer.parseInt(state.get("stateVersionActive")))
                        .as("state version 9: the bounded sweep (ADR 0072)")
                        .isGreaterThanOrEqualTo(9);
                assertThat(closed).as("every session exported as closed").isEqualTo(opened);
            }
        } finally {
            results.attach();
        }
    }
}

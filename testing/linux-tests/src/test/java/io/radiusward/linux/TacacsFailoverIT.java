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
import java.util.List;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Test;

/**
 * TACACS+ accounting through the cluster under fault (ADR 0070): two RADIUS servers take accounting records from
 * devices in the tools container while the leader is killed with SIGKILL. A record is answered SUCCESS only after its
 * commit; one that gets ERROR or no answer during the election is sent again, unchanged, as a device does. Every record
 * is acknowledged in the end, and every acknowledged one is in PostgreSQL ({@code tacacs_accounting}) exactly once.
 * Then the whole run is sent again: every record is a duplicate the replicated state still knows, nothing new is
 * committed and the export still holds each record once.
 */
@Epic("TACACS+")
@Feature("Accounting under fault")
@Link(name = "ADR 0070", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0070-tacacs-plus.md")
class TacacsFailoverIT {

    private static final int TASKS = 3000; // per RADIUS server; 4 records each
    private static final int RATE = 100; // records per second per RADIUS server: 120 s of load

    @Test
    void killingTheLeaderLosesNoAcknowledgedTacacsRecord() {
        try (ContainerCluster cluster = new ContainerCluster(
                "tacacs-failover",
                ContainerCluster.Options.defaults().postgres(true).tacacs())) {
            cluster.start();
            ContainerCluster.Member leader = cluster.awaitLeader(Duration.ofSeconds(60));
            awaitStateVersion10(cluster, leader);
            long startTime = System.currentTimeMillis() / 1000;
            List<ContainerCluster.Member> servers = cluster.radiusServers();

            CompletableFuture<ContainerCluster.TacacsLoadResult> a = CompletableFuture.supplyAsync(
                    () -> cluster.tacacsLoad(servers.get(0), TASKS, RATE, "a", startTime, "/tmp/tacacs-a.csv"));
            CompletableFuture<ContainerCluster.TacacsLoadResult> b = CompletableFuture.supplyAsync(
                    () -> cluster.tacacsLoad(servers.get(1), TASKS, RATE, "b", startTime, "/tmp/tacacs-b.csv"));
            ContainerCluster.sleep(30_000);
            ContainerCluster.Member killed = cluster.awaitLeader(Duration.ofSeconds(10));
            System.out.printf("killing the leader %s under TACACS+ accounting load%n", killed.name());
            cluster.kill(killed);
            cluster.awaitLeaderOtherThan(killed, Duration.ofSeconds(30));

            for (ContainerCluster.TacacsLoadResult r : List.of(a.join(), b.join())) {
                assertThat(r.failed())
                        .as("every record acknowledged in the end")
                        .isZero();
                assertThat(r.acknowledged()).isEqualTo(TASKS * 4L);
            }
            cluster.awaitExportCaughtUp("pg", Duration.ofMinutes(3));
            assertThat(cluster.verifyTacacsExport("/tmp/tacacs-a.csv").getStdout())
                    .contains("records=" + TASKS * 4)
                    .contains("lost=0");
            assertThat(cluster.verifyTacacsExport("/tmp/tacacs-b.csv").getStdout())
                    .contains("lost=0");

            // the same records again, each to the other RADIUS server: duplicates, known to the replicated state
            double accountedBefore = tacacs(cluster, "accounted");
            double duplicatesBefore = tacacs(cluster, "accounting_duplicates");
            List<ContainerCluster.TacacsLoadResult> again = List.of(
                    cluster.tacacsLoad(servers.get(1), TASKS, 4 * RATE, "a", startTime, "/tmp/tacacs-a2.csv"),
                    cluster.tacacsLoad(servers.get(0), TASKS, 4 * RATE, "b", startTime, "/tmp/tacacs-b2.csv"));
            for (ContainerCluster.TacacsLoadResult r : again) {
                assertThat(r.failed()).isZero();
            }
            assertThat(tacacs(cluster, "accounted") - accountedBefore)
                    .as("nothing committed anew")
                    .isZero();
            assertThat(tacacs(cluster, "accounting_duplicates") - duplicatesBefore)
                    .as("every record of both runs a duplicate")
                    .isEqualTo(2.0 * TASKS * 4);
            cluster.awaitExportCaughtUp("pg", Duration.ofMinutes(2));
            assertThat(cluster.verifyTacacsExport("/tmp/tacacs-a2.csv").getStdout())
                    .as("still once each in PostgreSQL")
                    .contains("lost=0");
            assertThat(cluster.psql("SELECT count(*) FROM tacacs_accounting").trim())
                    .isEqualTo(Integer.toString(2 * TASKS * 4));
        }
    }

    /** Waits until the cluster runs state version 10, which keeps TACACS+ records; members report it every minute. */
    private static void awaitStateVersion10(ContainerCluster cluster, ContainerCluster.Member leader) {
        long deadline = System.nanoTime() + Duration.ofMinutes(4).toNanos();
        while (System.nanoTime() < deadline) {
            var state = cluster.state(leader);
            if (state != null && Integer.parseInt(state.getOrDefault("stateVersionActive", "0")) >= 10) {
                return;
            }
            ContainerCluster.sleep(2_000);
        }
        throw new IllegalStateException("state version 10 not active: " + cluster.state(leader));
    }

    /** A TACACS+ result counted on both RADIUS servers ({@code radiusward_server_tacacs_total}). */
    private static double tacacs(ContainerCluster cluster, String result) {
        double sum = 0;
        for (ContainerCluster.Member s : cluster.radiusServers()) {
            for (String line : cluster.metrics(s).split("\n")) {
                if (line.startsWith("radiusward_server_tacacs_total{") && line.contains("result=\"" + result + "\"")) {
                    sum += Double.parseDouble(line.substring(line.lastIndexOf(' ') + 1));
                }
            }
        }
        return sum;
    }
}

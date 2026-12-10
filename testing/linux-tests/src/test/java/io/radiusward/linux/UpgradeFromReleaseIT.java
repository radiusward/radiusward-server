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
 * A rolling upgrade from the previous release to the build under test, as an operator does it: a cluster, its RADIUS
 * servers and its PostgreSQL export running the released image, with sessions, their snapshots and exported rows; then
 * each member replaced in turn, followers first and the leader last, then each RADIUS server, under load. Nothing
 * acknowledged before or during the upgrade is lost, from the replicated state or from PostgreSQL; a retransmission of
 * an event acknowledged by the old release is still a duplicate; the cluster applies the new code's state version.
 * Upgrades from the release named by {@code -Dradiusward.previous.image}, moved at every release.
 */
@Epic("Operations")
@Feature("Upgrade from the previous release")
@Link(
        name = "ADR 0005",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0005-log-determinism-versioning.md")
class UpgradeFromReleaseIT {

    /** The release this build upgrades from; moved to each new release (docs/operations/release.md). */
    static final String PREVIOUS =
            System.getProperty("radiusward.previous.image", "ghcr.io/radiusward/radiusward-server:0.4.0");

    @Test
    void aRollingUpgradeFromThePreviousReleaseLosesNothing() {
        try (ContainerCluster cluster = new ContainerCluster(
                "upgrade-from-release",
                ContainerCluster.Options.defaults()
                        .postgres(true)
                        .release(PREVIOUS)
                        .env("RADIUSWARD_SNAPSHOT_INTERVAL", "20s"))) {
            cluster.start();

            // the release's own state: sessions with interims, snapshots of them, their rows in PostgreSQL
            LoadResult before = cluster.load(10, 2000, 400, Duration.ofSeconds(30), "/tmp/before.csv");
            assertThat(before.failed())
                    .as("the release acknowledges everything")
                    .isZero();
            ContainerCluster.sleep(25_000); // at least one snapshot interval
            for (ContainerCluster.Member n : cluster.nodes()) {
                assertThat(ContainerCluster.metric(cluster.metrics(n), "radiusward_snapshots_total"))
                        .as(n.name() + " has a snapshot of the release's state")
                        .isPositive();
            }
            cluster.awaitExportCaughtUp("pg", Duration.ofMinutes(2));
            long appliedBefore = Long.parseLong(
                    cluster.state(cluster.awaitLeader(Duration.ofSeconds(30))).get("applied"));

            // the rolling upgrade, under load: followers first, the leader last, then the RADIUS servers
            CompletableFuture<LoadResult> during = CompletableFuture.supplyAsync(
                    () -> cluster.load(10, 2000, 200, Duration.ofSeconds(240), "/tmp/during.csv", 1_000_000));
            ContainerCluster.sleep(15_000);
            ContainerCluster.Member leader = cluster.awaitLeader(Duration.ofSeconds(30));
            for (ContainerCluster.Member n : List.copyOf(cluster.nodes())) {
                if (!n.name().equals(leader.name())) {
                    cluster.upgrade(n);
                    cluster.awaitConverged(Duration.ofMinutes(2));
                }
            }
            cluster.upgrade(leader);
            cluster.awaitLeader(Duration.ofSeconds(60));
            cluster.awaitConverged(Duration.ofMinutes(2));
            for (ContainerCluster.Member s : List.copyOf(cluster.radiusServers())) {
                cluster.upgrade(s);
                ContainerCluster.sleep(10_000); // the NAS's retransmissions move to it again
            }
            LoadResult duringResult = during.join();
            assertThat(duringResult.failed())
                    .as("every request answered through the upgrade, by one server or the other")
                    .isZero();

            // nothing acknowledged is lost, from the state or from PostgreSQL
            assertThat(cluster.verifyAcks("/tmp/before.csv").getExitCode())
                    .as("everything the release acknowledged is in the upgraded cluster's state")
                    .isZero();
            assertThat(cluster.verifyAcks("/tmp/during.csv").getExitCode())
                    .as("everything acknowledged during the upgrade")
                    .isZero();
            cluster.awaitExportCaughtUp("pg", Duration.ofMinutes(3));
            assertThat(cluster.verifyExport("/tmp/before.csv").getStdout()).contains("lost=0");
            assertThat(cluster.verifyExport("/tmp/during.csv").getStdout()).contains("lost=0");

            // what the release acknowledged is still known: sent again, nothing is applied twice
            ContainerCluster.Member newLeader = cluster.awaitLeader(Duration.ofSeconds(30));
            long appliedAfter = Long.parseLong(cluster.state(newLeader).get("applied"));
            LoadResult again = cluster.load(10, 2000, 400, Duration.ofSeconds(30), "/tmp/again.csv");
            assertThat(again.failed()).isZero();
            ContainerCluster.sleep(3_000); // anything applied wrongly would be counted by now
            assertThat(Long.parseLong(cluster.state(newLeader).get("applied")))
                    .as("the release's events again: duplicates, not applied")
                    .isEqualTo(appliedAfter);
            assertThat(appliedAfter).isGreaterThan(appliedBefore);

            assertThat(cluster.state(newLeader).get("stateVersionActive"))
                    .as("the cluster applies the new code's state version once every member runs it")
                    .isEqualTo(cluster.state(newLeader).get("stateVersionSupported"));
        }
    }
}

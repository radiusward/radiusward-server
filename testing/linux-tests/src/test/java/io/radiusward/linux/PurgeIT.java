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
import java.util.List;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Test;

/**
 * Steady load for {@code -Dradiusward.purge.minutes} (default 60) with snapshots every minute, 4 MiB segments
 * and PostgreSQL attached: the archive on every member stays bounded while far more log than that is written,
 * and nothing acknowledged is missing in the database.
 */
@Epic("Cluster")
@Feature("Log purge")
@Link(name = "ADR 0014", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0014-log-purge.md")
class PurgeIT {

    @Test
    void diskStaysBoundedUnderSteadyLoad() {
        int minutes = Integer.getInteger("radiusward.purge.minutes", 60);
        try (ContainerCluster cluster = new ContainerCluster(
                "purge",
                ContainerCluster.Options.defaults()
                        .postgres(true)
                        .env("RADIUSWARD_SNAPSHOT_INTERVAL", "1m")
                        .env("RADIUSWARD_ARCHIVE_SEGMENT_LENGTH", "4m")
                        .env("RADIUSWARD_LOG_PURGE_INTERVAL", "10s"))) {
            cluster.start();
            CompletableFuture<LoadResult> load = CompletableFuture.supplyAsync(
                    () -> cluster.load(10, 3000, 600, Duration.ofMinutes(minutes), "/tmp/acks.csv"));
            List<Long> sizes = new ArrayList<>();
            for (int m = 1; m <= minutes; m++) {
                ContainerCluster.sleep(60_000);
                long max = 0;
                ContainerCluster.Member largest = null;
                for (ContainerCluster.Member n : cluster.nodes()) {
                    String du = cluster.shell(n, "du -sb /var/lib/radiusward/node-*/archive | cut -f1")
                            .getStdout()
                            .trim();
                    long size = Long.parseLong(du);
                    if (largest == null || size > max) {
                        max = size;
                        largest = n;
                    }
                }
                sizes.add(max);
                // what decides the archive's size, so that a spike explains itself: snapshots taken (the purge keeps
                // the log after the second-latest), how far the purge may go, and where the archive starts
                String metrics = cluster.metrics(largest);
                System.out.printf(
                        "minute %d: largest archive %d MiB (%s): snapshots %.0f, log at %d MiB, purge floor %d MiB,"
                                + " archive from %d MiB%n",
                        m,
                        max >> 20,
                        largest.name(),
                        ContainerCluster.metric(metrics, "radiusward_snapshots_total"),
                        (long) ContainerCluster.metric(metrics, "radiusward_cluster_log_position_bytes") >> 20,
                        (long) ContainerCluster.metric(metrics, "radiusward_log_purge_floor_bytes") >> 20,
                        (long) ContainerCluster.metric(metrics, "radiusward_log_start_bytes") >> 20);
            }
            LoadResult result = load.join();
            assertThat(result.failed()).isZero();
            long written = Long.parseLong(String.valueOf((long) ContainerCluster.metric(
                    cluster.metrics(cluster.nodes().get(0)), "radiusward_cluster_log_position_bytes")));
            long late = sizes.subList(sizes.size() / 2, sizes.size()).stream()
                    .mapToLong(Long::longValue)
                    .max()
                    .orElse(0);
            long early = sizes.subList(0, sizes.size() / 2).stream()
                    .mapToLong(Long::longValue)
                    .max()
                    .orElse(0);
            System.out.printf(
                    "log written %d MiB, largest archive %d MiB in the first half, %d MiB in the second%n",
                    written >> 20, early >> 20, late >> 20);
            assertThat(written).as("more log written than kept: purged").isGreaterThan(2 * late);
            // a snapshot that runs late keeps one interval of log longer until the next one, and the archive moves
            // in whole segments: that much above the first half is normal; growing with the log is not (the second
            // half alone writes about half of `written`)
            long perInterval = written / minutes;
            assertThat(late)
                    .as("does not grow with the log: at most one snapshot interval of log and two segments more")
                    .isLessThanOrEqualTo(early + perInterval + (8L << 20));
            assertThat(late).as("bounded: a few snapshot intervals").isLessThan(64L << 20);
            for (ContainerCluster.Member n : cluster.nodes()) {
                assertThat(ContainerCluster.metric(cluster.metrics(n), "radiusward_log_start_bytes"))
                        .as(n.name() + " purged")
                        .isPositive();
            }
            cluster.awaitExportCaughtUp("pg", Duration.ofMinutes(2));
            assertThat(cluster.verifyExport("/tmp/acks.csv").getStdout()).contains("lost=0");
        }
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.exporter.ExportConfig;
import io.radiusward.exporter.SinkConfig;
import io.radiusward.server.ClusterQueries;
import io.radiusward.server.RadiusServer;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The sinks' state a RADIUS server asks the cluster for ({@code GET /sinks}): each sink, whether it is required, its
 * lease, and how far behind it is, caught up once the exporter has written what was committed.
 */
class SinksIT {

    @TempDir
    Path dir;

    @Test
    void aRadiusServerSeesTheSinksAsTheClusterKeepsThem() throws Exception {
        try (LocalCluster cluster = LocalCluster.builder(dir.toFile())
                        .members(3)
                        .radiusServers(1)
                        .export(id -> new ExportConfig(
                                List.of(
                                        new SinkConfig(
                                                "archive",
                                                "file",
                                                true,
                                                0,
                                                Duration.ofHours(4).toMillis(),
                                                false,
                                                2000,
                                                100,
                                                2000,
                                                Map.of(
                                                        "dir",
                                                        dir.resolve("archive/node-" + id)
                                                                .toString())),
                                        new SinkConfig(
                                                "mirror",
                                                "file",
                                                false,
                                                0,
                                                Duration.ofHours(4).toMillis(),
                                                true,
                                                500,
                                                50,
                                                2000,
                                                Map.of(
                                                        "dir",
                                                        dir.resolve("mirror/node-" + id)
                                                                .toString()))),
                                null,
                                null))
                        .start();
                FakeNas nas = new FakeNas()) {
            cluster.awaitLeader();
            cluster.awaitServersConnected();
            RadiusServer server = cluster.radiusServer(0);
            for (int i = 0; i < 20; i++) {
                nas.ack(server.radiusPort(), SessionIdentityIT.start(i + 1, "s-" + i, "u" + i, "aa-bb-cc-00-00-01"));
            }
            ClusterQueries.Sinks sinks =
                    Await.value(Duration.ofSeconds(30), "both sinks caught up, leases held", () -> {
                        ClusterQueries.Sinks s;
                        try {
                            s = server.sinks(Duration.ofSeconds(5));
                        } catch (java.util.concurrent.TimeoutException e) {
                            return null; // asked again
                        }
                        boolean done = s.sinks().size() == 2
                                && s.sinks().stream()
                                        .allMatch(k -> k.checkpoint() >= s.logPosition() && k.owner() >= 0);
                        return done ? s : null;
                    });
            assertThat(sinks.logPosition()).as("accounting was committed").isPositive();
            assertThat(sinks.sinks())
                    .extracting(ClusterQueries.Sink::name, ClusterQueries.Sink::required, ClusterQueries.Sink::detached)
                    .containsExactlyInAnyOrder(
                            org.assertj.core.groups.Tuple.tuple("archive", true, false),
                            org.assertj.core.groups.Tuple.tuple("mirror", false, false));
        }
    }
}

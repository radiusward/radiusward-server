/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.cluster.node;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import io.radiusward.testing.ShippedConfig;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The cluster member and backup configurations radiusward ships, the Compose stack's with the Kafka variant and the
 * local cluster's, read as {@code radiusward cluster-node} and {@code cluster-backup} read them at start: the member's
 * settings with its export, sinks and log purge, for every profile. A setting the strict readers refuse fails here
 * instead of in a user's first start.
 */
class ShippedNodeConfigTest {

    @TempDir
    Path dir;

    @Test
    void theComposeMembersReadTheirSettings() throws Exception {
        Path etc = ShippedConfig.copy("deploy/compose/config", dir.resolve("etc"));
        Files.createDirectories(etc.resolve("plugins"));
        for (String profile : List.of("compose.yaml", "compose.standard.yaml", "compose.large.yaml")) {
            Map<String, String> env = profile.equals("compose.yaml")
                    ? ShippedConfig.composeEnv(etc, "compose.yaml")
                    : ShippedConfig.composeEnv(etc, "compose.yaml", profile);
            ClusterNodeConfig member =
                    ClusterNodeConfig.from(Config.load(List.of(etc.resolve("cluster.properties")), env));
            assertThat(member.export().sinks())
                    .as(profile + ": the PostgreSQL sink")
                    .hasSize(1);
        }
        ClusterNodeConfig withKafka = ClusterNodeConfig.from(Config.load(
                List.of(etc.resolve("cluster.properties"), etc.resolve("kafka-sink.properties")),
                ShippedConfig.composeEnv(etc, "compose.yaml", "compose.kafka.yaml")));
        assertThat(withKafka.export().sinks()).as("PostgreSQL and Kafka").hasSize(2);
    }

    @Test
    void theComposeBackupReadsItsSettings() throws Exception {
        Path etc = ShippedConfig.copy("deploy/compose/config", dir.resolve("etc"));
        ClusterBackupNode.Settings backup = ClusterBackupNode.Settings.from(
                Config.load(List.of(etc.resolve("backup.properties")), ShippedConfig.composeEnv(etc, "compose.yaml")));
        assertThat(backup.members()).as("the three members").hasSize(3);
        assertThat(backup.port()).isEqualTo(9900);
        assertThat(backup.source()).isEqualTo(io.aeron.cluster.ClusterBackup.SourceType.FOLLOWER);
        assertThat(backup.interval()).isEqualTo(java.time.Duration.ofMinutes(5));
    }

    @Test
    void theLocalMembersReadTheirSettings() throws Exception {
        Path local = ShippedConfig.copy("config/local", dir.resolve("local"));
        for (int node = 0; node < 3; node++) {
            ClusterNodeConfig member = ClusterNodeConfig.from(Config.load(
                    List.of(local.resolve("cluster.properties"), local.resolve("node-" + node + ".properties")),
                    Map.of()));
            assertThat(member.nodeId()).isEqualTo(node);
        }
    }
}

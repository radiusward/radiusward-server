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
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Test;

/**
 * The Kafka sink as operators install it (ADR 0069): the release's plug-in zip on members in containers, a Kafka next to
 * them. Under load the member that exports to Kafka is killed with SIGKILL, inside a Kafka transaction as likely as not.
 * Another member takes the lease with a newer epoch; its producer fences the dead one's transactional id, its open
 * transaction is aborted, and the export resumes from the last committed checkpoint. Accounting is acknowledged
 * throughout, and every acknowledged session ends up in Kafka (read committed, newest version per session), equal to
 * the cluster: {@code radiusward admin verify-export} reading the topic back through the plug-in.
 */
@Epic("Export")
@Feature("Kafka sink")
@Link(name = "ADR 0069", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0069-kafka-sink.md")
class KafkaExportFailoverIT {

    @Test
    void killingTheExportingMemberLosesNothingInKafka() {
        try (ContainerCluster cluster = new ContainerCluster(
                "kafka-export-failover", ContainerCluster.Options.defaults().kafka(true))) {
            cluster.start();
            CompletableFuture<LoadResult> load = CompletableFuture.supplyAsync(
                    () -> cluster.load(10, 3000, 300, Duration.ofSeconds(150), "/tmp/acks.csv"));
            ContainerCluster.sleep(30_000);
            cluster.awaitExportLagBelow("kafka", 1 << 20, Duration.ofSeconds(60)); // exporting, keeping up
            ContainerCluster.SinkRow before = cluster.sinks().get("kafka");
            ContainerCluster.Member exporter = cluster.nodes().get(before.owner());
            System.out.printf("kafka sink: %s exports it (epoch %d)%n", exporter.name(), before.epoch());
            cluster.kill(exporter);

            LoadResult result = load.join();
            assertThat(result.failed())
                    .as("ACKs never depended on the exporting member")
                    .isZero();
            cluster.awaitExportCaughtUp("kafka", Duration.ofMinutes(3));
            ContainerCluster.SinkRow after = cluster.sinks().get("kafka");
            System.out.printf("kafka sink: member %d exports it now (epoch %d)%n", after.owner(), after.epoch());
            assertThat(after.owner()).as("another member took the sink over").isNotEqualTo(before.owner());
            assertThat(after.epoch()).as("with a newer epoch").isGreaterThan(before.epoch());

            String report = cluster.verifyKafkaExport("/tmp/acks.csv").getStdout();
            assertThat(report).contains("lost=0");
        }
    }
}

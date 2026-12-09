/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.testing.Await;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import org.junit.jupiter.api.Test;

/**
 * The Kafka sink as operators install it (ADR 0069): the release's plug-in zip unpacked into {@code export.plugins.dir}
 * of members started from radiusward.jar, which has none of it. The members find the sink type there, open it (the
 * Kafka client's classes link, slf4j included), and the client's own log lines reach the member's log through the
 * bridge in the zip. No broker is needed for that: without transactions opening only builds the producer; the batches
 * then fail and are retried, which is not what this test looks at.
 */
@Epic("Export")
@Feature("Kafka sink")
@Link(name = "ADR 0069", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0069-kafka-sink.md")
class KafkaPluginIT extends E2eTestBase {

    @Override
    void configure(ProcessCluster cluster) throws Exception {
        Path plugins = Path.of(System.getProperty("radiusward.kafka.plugin", "target/kafka-plugin"));
        assertThat(plugins.resolve("kafka-clients-4.4.0.jar"))
                .as("the unpacked plug-in zip")
                .exists();
        cluster.clusterConfig("""
                export.plugins.dir=%s
                export.sinks=stream
                sink.stream.type=kafka
                sink.stream.bootstrap.servers=127.0.0.1:9
                sink.stream.transactions=false
                """.formatted(plugins.toAbsolutePath()));
    }

    @Test
    void membersLoadTheSinkFromThePluginDirectory() throws Exception {
        String leader = cluster.awaitLeader();
        Path log = dir.resolve(leader + ".log");
        Await.until(
                Duration.ofSeconds(30),
                "the Kafka sink's start in " + log,
                () -> read(log).contains("sink stream (kafka) open")
                        && read(log).contains("Kafka version")); // the log is written asynchronously
        String text = Files.readString(log);
        assertThat(text).contains("sink plug-ins from").contains("sink stream (kafka) open");
        assertThat(text).as("the Kafka client logs into the member's Log4j2").contains("Kafka version");
        assertThat(text).doesNotContain("NoClassDefFoundError").doesNotContain("No SLF4J providers");
    }

    /** The log's text so far, empty before it exists. */
    private static String read(Path log) {
        try {
            return Files.exists(log) ? Files.readString(log) : "";
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}

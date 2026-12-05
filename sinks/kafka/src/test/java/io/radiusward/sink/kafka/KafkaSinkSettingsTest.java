/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.kafka;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.export.SinkContext;
import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.Test;

/** How {@code sink.<name>.*} becomes the Kafka clients' settings; no broker needed. */
class KafkaSinkSettingsTest {

    private static SinkContext context(Map<String, String> settings) {
        return new SinkContext("stream", 2, settings, null);
    }

    @Test
    void passesKafkaSettingsThroughToEveryClient() {
        Properties p = KafkaSink.clientProperties(context(Map.of(
                "bootstrap.servers", "k1:9092",
                "kafka.security.protocol", "SASL_SSL",
                "kafka.sasl.mechanism", "SCRAM-SHA-512",
                "mode", "sessions")));
        assertThat(p)
                .containsEntry("bootstrap.servers", "k1:9092")
                .containsEntry("client.id", "radiusward-stream-m2")
                .containsEntry("security.protocol", "SASL_SSL")
                .containsEntry("sasl.mechanism", "SCRAM-SHA-512")
                .doesNotContainKey("mode");
    }

    @Test
    void refusesTheSettingsTheSinkManages() {
        for (String key : KafkaSink.MANAGED) {
            assertThatThrownBy(() -> KafkaSink.clientProperties(
                            context(Map.of("bootstrap.servers", "k1:9092", "kafka." + key, "x"))))
                    .as(key)
                    .hasMessageContaining("sink.stream.kafka." + key + " is set by the sink itself");
        }
        assertThatThrownBy(() -> KafkaSink.clientProperties(
                        context(Map.of("bootstrap.servers", "k1:9092", "kafka.bootstrap.servers", "k2:9092"))))
                .hasMessageContaining("use sink.stream.bootstrap.servers");
        assertThatThrownBy(() -> KafkaSink.clientProperties(context(Map.of())))
                .hasMessageContaining("sink.stream.bootstrap.servers is required");
    }

    @Test
    void theProducerIsIdempotentAndTransactionalUnlessSwitchedOff() {
        SinkContext c = context(Map.of("bootstrap.servers", "k1:9092"));
        Properties p = KafkaSink.producerProperties(c, KafkaSink.clientProperties(c), true);
        assertThat(p)
                .containsEntry("acks", "all")
                .containsEntry("enable.idempotence", "true")
                .containsEntry("transactional.id", "radiusward-stream")
                .containsEntry("buffer.memory", Long.toString(8L << 20));

        SinkContext own = context(Map.of(
                "bootstrap.servers", "k1:9092", "transactional.id", "billing", "kafka.buffer.memory", "33554432"));
        assertThat(KafkaSink.producerProperties(own, KafkaSink.clientProperties(own), true))
                .containsEntry("transactional.id", "billing")
                .containsEntry("buffer.memory", "33554432");

        assertThat(KafkaSink.producerProperties(c, KafkaSink.clientProperties(c), false))
                .doesNotContainKey("transactional.id")
                .containsEntry("enable.idempotence", "true");
    }
}

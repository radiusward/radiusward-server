/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.kafka;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.List;
import org.apache.kafka.clients.consumer.MockConsumer;
import org.apache.kafka.common.Node;
import org.apache.kafka.common.PartitionInfo;
import org.junit.jupiter.api.Test;

/** A topic created just before shows in a broker's metadata a moment later: the sink waits for it, a while. */
class TopicMetadataTest {

    private static final Node BROKER = new Node(0, "localhost", 9092);

    @Test
    void aTopicThatAppearsShortlyAfterIsFound() throws Exception {
        MockConsumer<String, String> consumer = new MockConsumer<>("earliest");
        Thread.ofPlatform().start(() -> {
            try {
                Thread.sleep(300);
            } catch (InterruptedException e) {
                return;
            }
            consumer.updatePartitions(
                    "k.checkpoints", List.of(new PartitionInfo("k.checkpoints", 0, BROKER, null, null)));
        });
        List<PartitionInfo> partitions = KafkaSink.partitions(consumer, "k.checkpoints", Duration.ofSeconds(5));
        assertThat(partitions).extracting(PartitionInfo::partition).containsExactly(0);
    }

    @Test
    void aTopicThatNeverAppearsIsEmptyAfterTheWait() {
        MockConsumer<String, String> consumer = new MockConsumer<>("earliest");
        long start = System.nanoTime();
        assertThat(KafkaSink.partitions(consumer, "missing", Duration.ofMillis(300)))
                .isEmpty();
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isGreaterThanOrEqualTo(Duration.ofMillis(300));
    }

    @Test
    void anInterruptedWaitEndsAtOnceAndKeepsTheInterrupt() {
        MockConsumer<String, String> consumer = new MockConsumer<>("earliest");
        Thread.currentThread().interrupt();
        try {
            long start = System.nanoTime();
            assertThat(KafkaSink.partitions(consumer, "missing", Duration.ofSeconds(5)))
                    .isEmpty();
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(1));
            assertThat(Thread.currentThread().isInterrupted()).isTrue();
        } finally {
            Thread.interrupted(); // clear it for the next test
        }
    }
}

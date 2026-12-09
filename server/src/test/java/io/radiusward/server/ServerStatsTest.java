/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.server.ServerStats.Counter;
import java.util.concurrent.CountDownLatch;
import org.junit.jupiter.api.Test;

class ServerStatsTest {

    @Test
    void aCounterTwoThreadsWriteLosesNoIncrement() throws Exception {
        ServerStats stats = new ServerStats();
        int each = 500_000;
        CountDownLatch go = new CountDownLatch(1);
        Runnable writer = () -> {
            try {
                go.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
            for (int i = 0; i < each; i++) {
                stats.incrementShared(Counter.RING_FULL);
            }
        };
        Thread udp = new Thread(writer, "as-the-udp-agent");
        Thread client = new Thread(writer, "as-the-cluster-client");
        udp.start();
        client.start();
        go.countDown();
        udp.join();
        client.join();
        assertThat(stats.get(Counter.RING_FULL)).isEqualTo(2L * each);
    }

    @Test
    void aSingleWriterCounterCounts() {
        ServerStats stats = new ServerStats();
        stats.increment(Counter.RECEIVED);
        stats.increment(Counter.RECEIVED);
        assertThat(stats.get(Counter.RECEIVED)).isEqualTo(2);
    }
}

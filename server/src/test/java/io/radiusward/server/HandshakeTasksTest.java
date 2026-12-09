/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.testing.Await;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class HandshakeTasksTest {

    /** The next connection whose tasks are done. */
    private static Object awaitDone(HandshakeTasks tasks) {
        return Await.value(Duration.ofSeconds(10), "a connection whose tasks are done", tasks::poll);
    }

    @Test
    void tasksRunOffTheCallersThreadAndTheWaitingConnectionComesBack() throws Exception {
        try (HandshakeTasks tasks = new HandshakeTasks(1, 4)) {
            Thread[] ranOn = new Thread[1];
            Object connection = new Object();
            assertThat(tasks.submit(List.of(() -> ranOn[0] = Thread.currentThread()), connection))
                    .isTrue();
            assertThat(awaitDone(tasks)).isSameAs(connection);
            assertThat(ranOn[0]).isNotSameAs(Thread.currentThread());
            assertThat(ranOn[0].getName()).startsWith("radsec-handshake-");
            assertThat(tasks.running()).isZero();
            assertThat(tasks.poll()).isNull();
        }
    }

    @Test
    void aFailingTaskStillHandsTheConnectionBack() throws Exception {
        try (HandshakeTasks tasks = new HandshakeTasks(1, 4)) {
            Object connection = new Object();
            tasks.submit(
                    List.of(() -> {
                        throw new IllegalStateException("certificate check failed");
                    }),
                    connection);
            assertThat(awaitDone(tasks)).isSameAs(connection);
        }
    }

    @Test
    void aFullPoolRefusesInsteadOfBlocking() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch started = new CountDownLatch(1);
        Runnable stuck = () -> {
            started.countDown();
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        };
        try (HandshakeTasks tasks = new HandshakeTasks(1, 1)) {
            assertThat(tasks.submit(List.of(stuck), "running")).isTrue();
            assertThat(started.await(10, TimeUnit.SECONDS)).isTrue();
            assertThat(tasks.submit(List.of(stuck), "queued")).isTrue();
            assertThat(tasks.submit(List.of(stuck), "refused")).isFalse();
            assertThat(tasks.running()).isEqualTo(2);
            release.countDown();
            assertThat(awaitDone(tasks)).isEqualTo("running");
            assertThat(awaitDone(tasks)).isEqualTo("queued");
        }
    }
}

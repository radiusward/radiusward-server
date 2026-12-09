/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

class AwaitTest {

    @Test
    void untilReturnsOnceTrueAndNamesWhatItWaitedForWhenNot() {
        AtomicInteger polls = new AtomicInteger();
        Await.until(Duration.ofSeconds(5), "the third poll", () -> polls.incrementAndGet() == 3);
        assertThat(polls).hasValue(3);
        assertThatThrownBy(() -> Await.until(Duration.ofMillis(50), "never", () -> false))
                .isInstanceOf(AssertionError.class)
                .hasMessage("timed out waiting for: never");
    }

    @Test
    void valueReturnsTheFirstNonNullResult() {
        AtomicInteger polls = new AtomicInteger();
        assertThat(Await.value(Duration.ofSeconds(5), "a value", () -> polls.incrementAndGet() < 2 ? null : "found"))
                .isEqualTo("found");
    }

    @Test
    void succeedsRetriesWhileTheAttemptThrowsAndKeepsTheLastFailure() {
        AtomicInteger attempts = new AtomicInteger();
        assertThat(Await.succeeds(Duration.ofSeconds(5), "the second attempt", () -> {
                    if (attempts.incrementAndGet() < 2) {
                        throw new java.io.IOException("not yet");
                    }
                    return attempts.get();
                }))
                .isEqualTo(2);
        assertThatThrownBy(() -> Await.succeeds(Duration.ofMillis(100), "a refused port", () -> {
                    throw new java.net.ConnectException("refused");
                }))
                .isInstanceOf(AssertionError.class)
                .hasMessage("timed out waiting for: a refused port")
                .hasRootCauseInstanceOf(java.net.ConnectException.class);
    }

    @Test
    void anErrorEndsSucceedsAtOnceRatherThanBeingRetried() {
        AtomicInteger attempts = new AtomicInteger();
        assertThatThrownBy(() -> Await.succeeds(Duration.ofSeconds(5), "an attempt that asserts", () -> {
                    attempts.incrementAndGet();
                    throw new AssertionError("not yet");
                }))
                .isInstanceOf(AssertionError.class)
                .hasMessage("not yet");
        assertThat(attempts).as("a condition to wait for belongs in until()").hasValue(1);
    }
}

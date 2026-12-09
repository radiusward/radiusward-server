/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import java.time.Duration;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/** Waiting in tests for something to become true, instead of a fixed sleep. */
public final class Await {

    private Await() {}

    /** Polls {@code condition} every 10 ms; fails with {@code what} when it is still false after {@code timeout}. */
    public static void until(Duration timeout, String what, BooleanSupplier condition) {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline) {
                throw new AssertionError("timed out waiting for: " + what);
            }
            try {
                Thread.sleep(10);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError("interrupted waiting for: " + what);
            }
        }
    }

    /** Polls {@code value} every 10 ms and returns its first non-null result; fails with {@code what} after the timeout. */
    public static <T> T value(Duration timeout, String what, Supplier<T> value) {
        Object[] found = new Object[1];
        until(timeout, what, () -> (found[0] = value.get()) != null);
        @SuppressWarnings("unchecked")
        T result = (T) found[0];
        return result;
    }

    /** An action that may throw while what it needs is not ready yet. */
    @FunctionalInterface
    public interface Attempt<T> {
        T get() throws Exception;
    }

    /**
     * Retries {@code attempt} every 250 ms until it returns without throwing an {@link Exception}, and returns its
     * result (an {@link Error}, such as an {@link AssertionError}, is not retried but ends the wait at once); after
     * {@code timeout} the last failure is rethrown inside an {@link AssertionError} naming {@code what}. For a service
     * that has started but does not answer yet, such as a container's port that Colima forwards a moment later.
     */
    public static <T> T succeeds(Duration timeout, String what, Attempt<T> attempt) {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (true) {
            try {
                return attempt.get();
            } catch (Exception e) {
                if (System.nanoTime() > deadline) {
                    throw new AssertionError("timed out waiting for: " + what, e);
                }
            }
            try {
                Thread.sleep(250);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError("interrupted waiting for: " + what);
            }
        }
    }

    /**
     * Waits up to 30 s until the database at {@code jdbcUrl} accepts a connection: a container reports itself started
     * before Docker on macOS (Colima) forwards its published port.
     */
    public static void database(String jdbcUrl, String user, String password) {
        succeeds(Duration.ofSeconds(30), "a connection to " + jdbcUrl, () -> {
            try (java.sql.Connection c = java.sql.DriverManager.getConnection(jdbcUrl, user, password)) {
                if (!c.isValid(5)) {
                    throw new java.sql.SQLException("the connection is not valid yet");
                }
                return c;
            }
        });
    }
}

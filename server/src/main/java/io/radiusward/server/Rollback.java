/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.util.ArrayDeque;
import java.util.Deque;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * What a start or a reload has opened so far, closed again newest first unless {@link #keep() kept}: each part is
 * registered the moment it exists, so a failure at any later step leaves nothing open, and no step needs cleanup code
 * of its own. Used with try-with-resources:
 *
 * <pre>{@code
 * try (Rollback opened = new Rollback()) {
 *     Store s = opened.add(Store.open(...));
 *     ...
 *     opened.keep(); // everything is in use now
 * }
 * }</pre>
 */
final class Rollback implements AutoCloseable {

    private static final Logger LOG = LogManager.getLogger(Rollback.class);

    private final Deque<AutoCloseable> opened = new ArrayDeque<>();
    private boolean kept;

    /** Registers {@code part} to be closed unless kept; {@code null} is ignored. Returns {@code part}. */
    <T extends AutoCloseable> T add(T part) {
        if (part != null) {
            opened.push(part);
        }
        return part;
    }

    /** Registers what stops a part that is not an {@link AutoCloseable} itself. */
    void onFailure(AutoCloseable stop) {
        opened.push(stop);
    }

    /**
     * Hands the newest registered part over to {@code owner}, which closes it from now on: the part is no longer closed
     * on its own (never twice).
     */
    <T extends AutoCloseable> T replaceNewest(T owner) {
        opened.pop();
        opened.push(owner);
        return owner;
    }

    /** Everything opened is in use: nothing is closed. */
    void keep() {
        kept = true;
    }

    /** Closes everything opened, newest first, unless kept; one that fails to close does not keep the others open. */
    @Override
    public void close() {
        if (kept) {
            return;
        }
        while (!opened.isEmpty()) {
            AutoCloseable part = opened.pop();
            try {
                part.close();
            } catch (Exception e) {
                if (e instanceof InterruptedException) {
                    Thread.currentThread().interrupt(); // said on, after the rest is closed
                }
                LOG.warn("closing what a failed start or reload opened: {}", e.toString());
            }
        }
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLEngine;

/**
 * The TLS and DTLS engines' delegated tasks of the {@link RadsecAgent}, on a small pool instead of its selector thread:
 * certificate checks and OCSP, which may wait for its timeout (ADR 0033). The agent hands over an engine and the
 * connection waiting for it, carries on with every other connection, and resumes that one once {@link #poll} returns
 * it. A full pool refuses the handshake rather than block.
 */
final class HandshakeTasks implements AutoCloseable {

    private final ThreadPoolExecutor pool;
    private final ConcurrentLinkedQueue<Object> done = new ConcurrentLinkedQueue<>();
    private final AtomicInteger running = new AtomicInteger();

    /**
     * @param threads threads running tasks
     * @param queued handshakes waiting for a thread; one more is refused
     */
    HandshakeTasks(int threads, int queued) {
        AtomicInteger n = new AtomicInteger();
        pool = new ThreadPoolExecutor(
                threads, threads, 0, TimeUnit.MILLISECONDS, new ArrayBlockingQueue<>(Math.max(1, queued)), r -> {
                    Thread t = new Thread(r, "radsec-handshake-" + n.incrementAndGet());
                    t.setDaemon(true);
                    return t;
                });
    }

    /**
     * Runs {@code engine}'s delegated tasks on the pool; {@code waiting} comes back from {@link #poll} when they are
     * done, whether they succeeded or not (the engine reports a failure on its next wrap or unwrap).
     *
     * @return {@code false} if the pool is full: the caller drops the handshake
     */
    boolean submit(SSLEngine engine, Object waiting) {
        List<Runnable> tasks = new ArrayList<>(2);
        Runnable task;
        while ((task = engine.getDelegatedTask()) != null) {
            tasks.add(task);
        }
        return submit(tasks, waiting);
    }

    /** {@code tasks} on the pool, then {@code waiting} back from {@link #poll}; {@code false} if the pool is full. */
    boolean submit(List<Runnable> tasks, Object waiting) {
        try {
            running.incrementAndGet();
            pool.execute(() -> {
                try {
                    for (Runnable t : tasks) {
                        t.run();
                    }
                } catch (RuntimeException e) {
                    // the engine keeps the failure and throws it on its next wrap or unwrap
                } finally {
                    done.add(waiting);
                    running.decrementAndGet();
                }
            });
            return true;
        } catch (RejectedExecutionException e) {
            running.decrementAndGet();
            return false;
        }
    }

    /** A connection whose tasks are done, {@code null} if none; on the agent's thread. */
    Object poll() {
        return done.poll();
    }

    /** Handshakes whose tasks are queued or running. */
    int running() {
        return running.get();
    }

    @Override
    public void close() {
        pool.shutdownNow();
    }
}

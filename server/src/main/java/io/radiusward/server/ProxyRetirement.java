/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

/**
 * The proxies a reload replaced (ADR 0078), still answering their requests in flight: polled by the authentication
 * agent's thread until each has none waiting, or its time is up, then closed. Closing on the agent's thread too.
 */
final class ProxyRetirement {

    /** What retiring needs of a proxy. */
    interface Retirable extends AutoCloseable {
        int poll(long nowNanos) throws IOException;

        int inFlight();

        @Override
        void close();
    }

    private record Retiring(Retirable proxy, long deadlineNanos) {}

    private final List<Retiring> retiring = new ArrayList<>();

    /** {@code proxy} replaced at {@code nowNanos}: closed once answered, at the latest after {@code graceNanos}. */
    synchronized void add(Retirable proxy, long nowNanos, long graceNanos) {
        retiring.add(new Retiring(proxy, nowNanos + graceNanos));
    }

    /** Polls each for its last answers; closes those with none waiting or past their deadline. */
    synchronized int poll(long nowNanos) throws IOException {
        int work = 0;
        for (Iterator<Retiring> it = retiring.iterator(); it.hasNext(); ) {
            Retiring r = it.next();
            work += r.proxy().poll(nowNanos);
            if (r.proxy().inFlight() == 0 || nowNanos - r.deadlineNanos() >= 0) {
                r.proxy().close();
                it.remove();
                work++;
            }
        }
        return work;
    }

    synchronized int size() {
        return retiring.size();
    }

    synchronized boolean isEmpty() {
        return retiring.isEmpty();
    }

    /** Closes every one at once: the agent stops. */
    synchronized void closeAll() {
        retiring.forEach(r -> r.proxy().close());
        retiring.clear();
    }
}

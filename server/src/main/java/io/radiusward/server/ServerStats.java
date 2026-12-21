/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.util.concurrent.atomic.AtomicLongArray;

/** RadiusServer counters, written by the agents with ordered stores and read by the management thread. */
public final class ServerStats {

    public enum Counter {
        RECEIVED,
        MALFORMED,
        UNKNOWN_NAS,
        NOT_ACCOUNTING,
        /** Status-Server (RFC 5997) answered: the RADIUS server is connected to the cluster */
        STATUS_SERVER,
        /** Status-Server not answered: no valid Message-Authenticator, or no cluster to acknowledge accounting */
        STATUS_SERVER_IGNORED,
        AUTHENTICATOR_FAILED,
        MESSAGE_AUTHENTICATOR_FAILED,
        MISSING_SESSION_ID,
        /** the NAS entry identifies devices by attribute, but the request had none of them (ADR 0019) */
        IDENTITY_MISSING,
        /**
         * a later identity attribute of the list was used: if the same device sends the first one on other packets,
         * its sessions split (ADR 0019)
         */
        IDENTITY_FALLBACK,
        /** a verified request of a device that is blocked, or not registered where unknown devices are refused */
        DEVICE_REFUSED,
        CACHE_HITS,
        RETRANSMIT_IN_FLIGHT,
        RESUBMITTED,
        RESUBMITTED_ON_NEW_LEADER,
        PENDING_FULL,
        RING_FULL,
        TOO_MANY_PROXY_STATES,
        SUBMITTED,
        OFFERED,
        BACK_PRESSURED,
        COMMITTED,
        DUPLICATES,
        STALE,
        REJECTED,
        TIMED_OUT,
        LATE_COMMITS,
        RESPONSES_SENT,
        SEND_FAILED,
        CLUSTER_CONNECTS,
        CLUSTER_DISCONNECTS,
        /**
         * the session dropped and connected again because commands waited for {@code server.cluster.answer.timeout}
         * without a word from the cluster: it had closed the session without telling (a leader restarted as the same
         * member)
         */
        CLUSTER_UNANSWERED
    }

    private final EnumCounters<Counter> counters = new EnumCounters<>(Counter.class);
    private final AtomicLongArray values = new AtomicLongArray(4);
    private static final int CONNECTED = 0;
    private static final int BOUND = 1;
    private static final int PENDING = 2;
    private static final int CACHE = 3;

    /** Single-writer increment (each counter is only touched by one agent thread). */
    void increment(Counter counter) {
        counters.incrementSingleWriter(counter);
    }

    /**
     * An increment of a counter more than one thread writes: {@link Counter#RING_FULL}, written by the UDP agent and the
     * cluster client agent, which run on threads of their own with {@code server.threads=dedicated}. A rare path (a
     * full ring), so the atomic add costs nothing that matters.
     */
    void incrementShared(Counter counter) {
        counters.increment(counter);
    }

    void connected(boolean connected) {
        values.setRelease(CONNECTED, connected ? 1 : 0);
    }

    void bound(boolean bound) {
        values.setRelease(BOUND, bound ? 1 : 0);
    }

    void gauges(int pending, int cacheSize) {
        values.setRelease(PENDING, pending);
        values.setRelease(CACHE, cacheSize);
    }

    public long get(Counter counter) {
        return counters.get(counter);
    }

    EnumCounters<Counter> counters() {
        return counters;
    }

    public boolean connected() {
        return values.getAcquire(CONNECTED) == 1;
    }

    public boolean bound() {
        return values.getAcquire(BOUND) == 1;
    }

    public long pending() {
        return values.getAcquire(PENDING);
    }

    public long cacheSize() {
        return values.getAcquire(CACHE);
    }
}

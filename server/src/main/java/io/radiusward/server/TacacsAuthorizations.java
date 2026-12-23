/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.tacacs.codec.Tacacs;
import java.nio.ByteBuffer;
import org.agrona.concurrent.ManyToManyConcurrentArrayQueue;
import org.agrona.concurrent.ManyToOneConcurrentArrayQueue;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * The authorization requests between the {@link TacacsAgent} and the {@link TacacsAuthorizer}s (ADR 0070): a fixed set
 * of slots, each holding a request as it arrived (revealed), the route of its session and the device it came from,
 * and the reply a worker wrote. The agent takes a free slot and offers it to {@link #work}; a worker decides it and
 * offers it to {@link #done}; the agent sends the reply and frees the slot. The queues order the writes, so a slot
 * belongs to one thread at a time. Allocated once.
 */
final class TacacsAuthorizations {

    /** A reply: a header and a RESPONSE with a few arguments and a short message. */
    static final int REPLY_SIZE = 1024;

    final int capacity;
    final int requestSize;
    final UnsafeBuffer requests;
    final int[] requestLength;
    final long[] route;
    final int[] device;
    /** The reply's flags: UNENCRYPTED over TLS, SINGLE_CONNECT once agreed. */
    final int[] flags;

    final ByteBuffer[] replies;
    final UnsafeBuffer[] replyViews;
    final int[] replyLength;
    final ManyToManyConcurrentArrayQueue<Integer> work;
    final ManyToOneConcurrentArrayQueue<Integer> done;
    final Integer[] ids; // boxed once: the queues hold references, nothing is boxed per request

    private final int[] free;
    private int freeCount;
    private volatile AuthLog authLog;
    /** Per-request traces (ADR 0052), for the authorizers; {@code null}: none. */
    private volatile Tracer tracer;

    private TacacsRulesFile rules;

    /** @param maxBody the longest body a request may have ({@code tacacs.max.body}), at most 64k kept per slot */
    TacacsAuthorizations(int capacity, int maxBody) {
        this.capacity = capacity;
        this.requestSize = Tacacs.HEADER_LENGTH + Math.min(maxBody, 1 << 16);
        this.requests = new UnsafeBuffer(new byte[capacity * requestSize]);
        this.requestLength = new int[capacity];
        this.route = new long[capacity];
        this.device = new int[capacity];
        this.flags = new int[capacity];
        this.replies = new ByteBuffer[capacity];
        this.replyViews = new UnsafeBuffer[capacity];
        this.replyLength = new int[capacity];
        ByteBuffer all = ByteBuffer.allocate(capacity * REPLY_SIZE);
        for (int i = 0; i < capacity; i++) {
            replies[i] = all.slice(i * REPLY_SIZE, REPLY_SIZE);
            replyViews[i] = new UnsafeBuffer(replies[i]);
        }
        // the slots bound the requests; Agrona's queues need room for two at least
        this.work = new ManyToManyConcurrentArrayQueue<>(Math.max(2, capacity));
        this.done = new ManyToOneConcurrentArrayQueue<>(Math.max(2, capacity));
        this.ids = new Integer[capacity];
        this.free = new int[capacity];
        for (int i = 0; i < capacity; i++) {
            ids[i] = i; // Integer.valueOf caches only small values: these are created here, once
            free[i] = capacity - 1 - i;
        }
        this.freeCount = capacity;
    }

    /** A free slot, or -1 (agent thread only). */
    int allocate() {
        return freeCount == 0 ? -1 : free[--freeCount];
    }

    /** Returns a slot (agent thread only). */
    void release(int slot) {
        free[freeCount++] = slot;
    }

    int inUse() {
        return capacity - freeCount;
    }

    int requestOffset(int slot) {
        return slot * requestSize;
    }

    /** The rules the workers decide by, for a reload of the configuration; set before the workers start. */
    void rules(TacacsRulesFile rules) {
        this.rules = rules;
    }

    TacacsRulesFile rules() {
        return rules;
    }

    private volatile TacacsAuthorizer.Groups groups = TacacsAuthorizer.Groups.NONE;

    /** How a user's groups are looked up in the stores, as the workers do: for {@code POST /tacacs/check}. */
    void groups(TacacsAuthorizer.Groups groups) {
        this.groups = groups;
    }

    TacacsAuthorizer.Groups groups() {
        return groups;
    }

    /** The authentication log (ADR 0058) the workers write decisions to; {@code null}: none. */
    void authLog(AuthLog log) {
        this.authLog = log;
    }

    void tracer(Tracer tracer) {
        this.tracer = tracer;
    }

    Tracer tracer() {
        return tracer;
    }

    AuthLog authLog() {
        return authLog;
    }
}

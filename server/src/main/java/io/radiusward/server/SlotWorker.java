/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import org.agrona.concurrent.Agent;
import org.agrona.concurrent.ManyToManyConcurrentArrayQueue;
import org.agrona.concurrent.ManyToOneConcurrentArrayQueue;

/**
 * A worker over a table of request slots: takes the next slot an agent offered to the work queue, decides it, writes
 * the reply's length into the table and hands the slot back through the done queue. Several workers share the queues;
 * each decides one slot at a time, on its own thread, where it may wait and allocate. The {@link AccessWorker} decides
 * Access-Requests this way, the {@link TacacsAuthorizer} TACACS+ authorization requests.
 */
abstract class SlotWorker implements Agent {

    final int index;
    private final ManyToManyConcurrentArrayQueue<Integer> work;
    private final ManyToOneConcurrentArrayQueue<Integer> done;
    private final int[] replyLength;
    private long errors;

    SlotWorker(
            int index,
            ManyToManyConcurrentArrayQueue<Integer> work,
            ManyToOneConcurrentArrayQueue<Integer> done,
            int[] replyLength) {
        this.index = index;
        this.work = work;
        this.done = done;
        this.replyLength = replyLength;
    }

    @Override
    public final int doWork() {
        Integer id = work.poll();
        if (id == null) {
            return 0;
        }
        int slot = id;
        int length;
        try {
            length = decide(slot);
        } catch (RuntimeException e) {
            length = failed(slot, e);
        }
        replyLength[slot] = length;
        while (!done.offer(id)) {
            Thread.onSpinWait(); // the done queue has a place for every slot: only momentarily contended
        }
        return 1;
    }

    /** Decides the request in {@code slot} and writes its reply into the slot; the reply's length, 0 for none. */
    abstract int decide(int slot);

    /**
     * {@link #decide} threw: what the slot is answered with instead; its length, 0 for no answer. Called on every
     * failure; {@link #logFailure()} says whether this one is worth a log line.
     */
    abstract int failed(int slot, RuntimeException e);

    /** Whether this failure is the first or a thousandth: never a log line per request. */
    final boolean logFailure() {
        return errors++ % 1000 == 0;
    }

    /** The failures so far, this one included once {@link #logFailure()} counted it. */
    final long failures() {
        return errors;
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import org.agrona.concurrent.UnsafeBuffer;

/**
 * The TACACS+ accounting commands waiting for their commit (ADR 0070): each kept as sent, so that after a new leader
 * the {@link TacacsAgent} can submit it again (the cluster recognises a record it committed before as a duplicate).
 * A slot is freed when its session ends: answered, timed out or its connection closed. Allocated once; used on the
 * agent's thread only.
 */
final class TacacsAccountingPending {

    /** A command, header and body: a record whose arguments take more is answered with ERROR. */
    static final int SLOT_SIZE = 8192;

    final UnsafeBuffer commands;
    final int[] length;
    private final boolean[] used;
    private final int[] free;
    private int freeCount;

    TacacsAccountingPending(int capacity) {
        this.commands = new UnsafeBuffer(new byte[capacity * SLOT_SIZE]);
        this.length = new int[capacity];
        this.used = new boolean[capacity];
        this.free = new int[capacity];
        for (int i = 0; i < capacity; i++) {
            free[i] = capacity - 1 - i;
        }
        this.freeCount = capacity;
    }

    int capacity() {
        return used.length;
    }

    /** A free slot, or -1. */
    int allocate() {
        if (freeCount == 0) {
            return -1;
        }
        int slot = free[--freeCount];
        used[slot] = true;
        return slot;
    }

    void release(int slot) {
        if (used[slot]) {
            used[slot] = false;
            free[freeCount++] = slot;
        }
    }

    boolean inUse(int slot) {
        return used[slot];
    }

    int inUse() {
        return used.length - freeCount;
    }

    static int offset(int slot) {
        return slot * SLOT_SIZE;
    }
}

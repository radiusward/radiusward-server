/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import org.agrona.BufferUtil;
import org.agrona.concurrent.UnsafeBuffer;
import org.agrona.concurrent.ringbuffer.OneToOneRingBuffer;
import org.agrona.concurrent.ringbuffer.RingBuffer;
import org.agrona.concurrent.ringbuffer.RingBufferDescriptor;

/**
 * Between the {@link TacacsAgent} and the {@link ClusterClientAgent} (ADR 0070): TACACS+ accounting records to the
 * cluster as {@code TacacsAccounting} commands, their {@code TacacsAccountingResult}s back after the commit, and word
 * of a new leader, after which the agent submits what is still pending again. One producer and one consumer per ring:
 * the RADIUS accounting ring has its own.
 */
final class TacacsClusterLink {

    /** A {@code TacacsAccounting} command, SBE header and body. */
    static final int COMMAND_MSG = 1;

    /** A {@code TacacsAccountingResult}, SBE header and body. */
    static final int RESULT_MSG = 2;

    /** A new leader or a new cluster session: commands offered to the old one may be gone. */
    static final int NEW_LEADER_MSG = 3;

    private static final int RING_CAPACITY = 1 << 20;

    final RingBuffer toCluster = ring();
    final RingBuffer fromCluster = ring();

    private static RingBuffer ring() {
        return new OneToOneRingBuffer(new UnsafeBuffer(
                BufferUtil.allocateDirectAligned(RING_CAPACITY + RingBufferDescriptor.TRAILER_LENGTH, 64)));
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.verifier.netlogon;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;

/**
 * The secure channels of this process, one per domain controller and computer account. A domain controller keeps one
 * session key per computer name: authenticating again replaces it, and logons over the older channel then return a user
 * session key nobody can use. So every connection, of every verifier with the same account, shares the channel.
 */
final class SecureChannels {

    static final SecureChannels SHARED = new SecureChannels();

    /** What NetrServerAuthenticate3 agreed on; {@link #retired} once it must not be used any more. */
    static final class Channel {
        final byte[] sessionKey;
        final long negotiated;
        private volatile boolean retired;

        Channel(byte[] sessionKey, long negotiated) {
            this.sessionKey = sessionKey;
            this.negotiated = negotiated;
        }

        boolean retired() {
            return retired;
        }

        /** The next connection authenticates anew; logons that end after this on the old channel do not count. */
        void retire() {
            retired = true;
        }
    }

    /** The password's hash is part of it: an account given with a wrong password must not borrow the right one's. */
    record Id(InetSocketAddress controller, String computer, ByteBuffer machineNtHash) {}

    interface Authentication {
        Channel run() throws IOException;
    }

    private static final class Slot {
        final ReentrantLock opening = new ReentrantLock();
        volatile Channel channel;
    }

    private final ConcurrentHashMap<Id, Slot> slots = new ConcurrentHashMap<>();

    /** The channel in use, or a new one; one thread authenticates, the others wait for it no longer than {@code timeout}. */
    Channel get(Id id, Duration timeout, Authentication authentication) throws IOException {
        Slot slot = slots.computeIfAbsent(id, i -> new Slot());
        Channel channel = slot.channel;
        if (channel != null && !channel.retired()) {
            return channel;
        }
        try {
            if (!slot.opening.tryLock(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                throw new IOException("the secure channel is still being opened");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted");
        }
        try {
            if (slot.channel == null || slot.channel.retired()) {
                slot.channel = authentication.run();
            }
            return slot.channel;
        } finally {
            slot.opening.unlock();
        }
    }
}

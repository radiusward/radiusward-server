/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.net.InetSocketAddress;
import org.agrona.DirectBuffer;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * Requests submitted to the cluster and not yet answered, in preallocated slots. A slot keeps exactly what
 * building the response needs: sender, NAS, Identifier, Request Authenticator, Proxy-State attributes and
 * whether to add a Message-Authenticator. The correlation id encodes slot and generation, so late or
 * duplicated commits for a reused slot are recognised. Owned by the UDP agent thread.
 *
 * <p>The free slots are a stack, so the lowest slots are used again and again; the encoded commands and Proxy-State
 * attributes (1.25 KiB a slot) are kept in chunks of {@link #CHUNK} slots, allocated the first time a slot of the
 * chunk is used. A table that never has more than a few hundred requests in flight keeps a few hundred KiB, not the
 * 20 MiB its full capacity would take; a pile-up (a leader election) allocates the chunks it reaches once and keeps
 * them.
 */
final class PendingTable {

    /** Room for Proxy-State attributes per request; requests with more are dropped. */
    static final int PROXY_STATE_CAPACITY = 256;

    /** Room for the encoded cluster command, for resubmission on a new leader; larger ones rely on NAS retransmits. */
    static final int COMMAND_CAPACITY = 1024;

    /** Slots per chunk of command and Proxy-State storage. */
    static final int CHUNK = 256;

    private final int capacity;
    private final int[] generation;
    private final boolean[] inUse;
    private final long[] cacheKey;
    private final long[] createdAt;
    private final long[] readyAt;
    private final int[] identifier;
    private final boolean[] withMessageAuthenticator;
    private final InetSocketAddress[] sender;
    private final long[] route;
    private final NasClient[] nas;
    private final int[] proxyStateLength;
    private final int[] commandLength;
    private final UnsafeBuffer[] commands;
    private final UnsafeBuffer authenticators;
    private final UnsafeBuffer[] proxyStates;
    private final int[] free;
    private int freeCount;
    private int size;

    PendingTable(int capacity) {
        this.capacity = capacity;
        generation = new int[capacity];
        inUse = new boolean[capacity];
        cacheKey = new long[capacity];
        createdAt = new long[capacity];
        readyAt = new long[capacity];
        identifier = new int[capacity];
        withMessageAuthenticator = new boolean[capacity];
        sender = new InetSocketAddress[capacity];
        route = new long[capacity];
        nas = new NasClient[capacity];
        proxyStateLength = new int[capacity];
        commandLength = new int[capacity];
        commands = new UnsafeBuffer[(capacity + CHUNK - 1) / CHUNK];
        authenticators = new UnsafeBuffer(new byte[capacity * 16]);
        proxyStates = new UnsafeBuffer[commands.length];
        free = new int[capacity];
        for (int i = 0; i < capacity; i++) {
            free[i] = capacity - 1 - i;
        }
        freeCount = capacity;
    }

    /** Allocates a slot; returns its correlation id, or {@code -1} when full. */
    long allocate(long key, long now, InetSocketAddress from, NasClient client, int id, boolean withMa) {
        return allocate(key, now, from, RadsecLink.UDP, client, id, withMa);
    }

    /** As above, for a request that came from {@code route} ({@link RadsecLink#UDP} or a RadSec connection). */
    long allocate(long key, long now, InetSocketAddress from, long via, NasClient client, int id, boolean withMa) {
        if (freeCount == 0) {
            return -1;
        }
        int slot = free[--freeCount];
        int chunk = slot / CHUNK;
        if (commands[chunk] == null) {
            int slots = Math.min(CHUNK, capacity - chunk * CHUNK);
            commands[chunk] = new UnsafeBuffer(new byte[slots * COMMAND_CAPACITY]);
            proxyStates[chunk] = new UnsafeBuffer(new byte[slots * PROXY_STATE_CAPACITY]);
        }
        inUse[slot] = true;
        cacheKey[slot] = key;
        createdAt[slot] = now;
        readyAt[slot] = 0;
        sender[slot] = from;
        route[slot] = via;
        nas[slot] = client;
        identifier[slot] = id;
        withMessageAuthenticator[slot] = withMa;
        proxyStateLength[slot] = 0;
        commandLength[slot] = 0;
        size++;
        return ((long) generation[slot] << 32) | slot;
    }

    /** Slot of a correlation id, or {@code -1} if it was released or reused since. */
    int slotOf(long correlationId) {
        int slot = (int) correlationId;
        if (slot < 0 || slot >= capacity || !inUse[slot] || generation[slot] != (int) (correlationId >>> 32)) {
            return -1;
        }
        return slot;
    }

    /** Correlation id of a slot in use. */
    long correlationId(int slot) {
        return ((long) generation[slot] << 32) | slot;
    }

    void release(int slot) {
        inUse[slot] = false;
        sender[slot] = null;
        nas[slot] = null;
        generation[slot] = (generation[slot] + 1) & 0x3FFF_FFFF; // fits ResponseCache.pendingOf()
        free[freeCount++] = slot;
        size--;
    }

    void authenticator(int slot, DirectBuffer source, int offset) {
        authenticators.putBytes(slot * 16, source, offset, 16);
    }

    /** Appends one Proxy-State attribute (header included); false if it does not fit. */
    boolean addProxyState(int slot, DirectBuffer source, int attributeOffset, int attributeLength) {
        int used = proxyStateLength[slot];
        if (used + attributeLength > PROXY_STATE_CAPACITY) {
            return false;
        }
        proxyStates(slot).putBytes(proxyStateOffset(slot) + used, source, attributeOffset, attributeLength);
        proxyStateLength[slot] = used + attributeLength;
        return true;
    }

    /** Keeps the encoded command for resubmission; returns false (and keeps nothing) if it is too large. */
    boolean command(int slot, DirectBuffer source, int offset, int length) {
        if (length > COMMAND_CAPACITY) {
            commandLength[slot] = 0;
            return false;
        }
        commands(slot).putBytes(commandOffset(slot), source, offset, length);
        commandLength[slot] = length;
        return true;
    }

    int commandLength(int slot) {
        return commandLength[slot];
    }

    /** Where the command of {@code slot} starts in {@link #commands(int)}. */
    int commandOffset(int slot) {
        return slot % CHUNK * COMMAND_CAPACITY;
    }

    /** The buffer holding the command of {@code slot}, a slot in use. */
    UnsafeBuffer commands(int slot) {
        return commands[slot / CHUNK];
    }

    boolean inUse(int slot) {
        return inUse[slot];
    }

    long cacheKey(int slot) {
        return cacheKey[slot];
    }

    long createdAt(int slot) {
        return createdAt[slot];
    }

    long readyAt(int slot) {
        return readyAt[slot];
    }

    void readyAt(int slot, long nanos) {
        readyAt[slot] = nanos;
    }

    int identifier(int slot) {
        return identifier[slot];
    }

    boolean withMessageAuthenticator(int slot) {
        return withMessageAuthenticator[slot];
    }

    long route(int slot) {
        return route[slot];
    }

    InetSocketAddress sender(int slot) {
        return sender[slot];
    }

    NasClient nas(int slot) {
        return nas[slot];
    }

    UnsafeBuffer authenticators() {
        return authenticators;
    }

    /** The buffer holding the Proxy-State attributes of {@code slot}, a slot in use. */
    UnsafeBuffer proxyStates(int slot) {
        return proxyStates[slot / CHUNK];
    }

    int proxyStateOffset(int slot) {
        return slot % CHUNK * PROXY_STATE_CAPACITY;
    }

    /** Chunks of command and Proxy-State storage allocated so far. */
    int chunks() {
        int n = 0;
        for (UnsafeBuffer b : commands) {
            if (b != null) {
                n++;
            }
        }
        return n;
    }

    int proxyStateLength(int slot) {
        return proxyStateLength[slot];
    }

    int capacity() {
        return capacity;
    }

    int size() {
        return size;
    }
}

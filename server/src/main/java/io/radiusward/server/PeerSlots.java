/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicIntegerArray;
import java.util.concurrent.atomic.AtomicLongArray;

/**
 * The slots of one transport's peers, RadSec and plain TCP connections or DTLS associations, and the generation of
 * each: a route names a slot and the generation of the peer in it, so a reply for a peer that has gone never reaches
 * the one that took its slot. It also counts the open peers, and the established ones per NAS index in an array the
 * transports share (CoA goes to any). The agent thread writes; {@link #open()} and {@link #connected} are read from any.
 *
 * <p>Each virtual server has a pool of its own, {@code default}'s first (ADR 0074): a limit on the peers it holds at
 * once in the one table, so a flood on one virtual server's port never takes another's. The pools together never
 * number more than the table ({@link VirtualServers} checks it at start and on every reload), so each is guaranteed.
 * A reload changes them ({@link #resize}): a pool made smaller than its open peers keeps them and refuses new ones
 * until they fall below it. Free slots come off a stack, so taking one never searches and never allocates.
 */
final class PeerSlots<P> {

    private final Object[] peers;
    private final int[] generations;
    /** The virtual server each open slot belongs to. */
    private final int[] owner;
    /** The free slots, the next one on top; the agent thread only. */
    private final int[] free;

    private int freeCount;
    /** The virtual server {@link #free(int)} last offered a slot to, which {@link #open(int, Object)} takes. */
    private int offeredTo;
    /** Each virtual server's pool by index, 0 for none; set by a reload from any thread. */
    private final AtomicIntegerArray limit = new AtomicIntegerArray(VirtualServers.MAX);

    private final AtomicIntegerArray openBy = new AtomicIntegerArray(VirtualServers.MAX);
    private final AtomicLongArray refusedBy = new AtomicLongArray(VirtualServers.MAX);
    private final AtomicIntegerArray connectedNas;
    private final AtomicInteger open = new AtomicInteger();

    /** {@code default}'s pool only, of {@code capacity} slots. */
    PeerSlots(int capacity, AtomicIntegerArray connectedNas) {
        this(Map.of(0, capacity), connectedNas);
    }

    /** A table just large enough for {@code sizes}, the pools by virtual server index. */
    PeerSlots(Map<Integer, Integer> sizes, AtomicIntegerArray connectedNas) {
        this(sizes.values().stream().mapToInt(Integer::intValue).sum(), sizes, connectedNas);
    }

    /**
     * @param table the slots of the table, which every pool shares and no reload changes
     * @param sizes the pools by virtual server index
     * @param connectedNas established peers per NAS index of {@link RadsecLink#clients}, shared by the transports
     */
    PeerSlots(int table, Map<Integer, Integer> sizes, AtomicIntegerArray connectedNas) {
        this.peers = new Object[table];
        this.generations = new int[table];
        this.owner = new int[table];
        this.free = new int[table];
        for (int i = 0; i < table; i++) {
            free[i] = table - 1 - i; // slot 0 on top
        }
        this.freeCount = table;
        sizes.forEach(limit::set);
        this.connectedNas = connectedNas;
    }

    /**
     * The slots of every pool for {@code default} and each virtual server with {@code pool}'s listeners.
     */
    static Map<Integer, Integer> sizes(int defaultSize, VirtualServers servers, ConnectionPool pool) {
        Map<Integer, Integer> sizes = new java.util.TreeMap<>();
        sizes.put(0, defaultSize);
        for (VirtualServers.VirtualServer v : servers.all()) {
            if (v.index() > 0 && v.pool(pool) > 0) {
                sizes.put(v.index(), v.pool(pool));
            }
        }
        return sizes;
    }

    /**
     * The virtual servers' pools after a reload (V5): a new one's from now on, a removed one's 0; {@code default}'s
     * stays. Any thread; the agent sees each at its next peer.
     */
    void resize(VirtualServers next, ConnectionPool pool) {
        for (int i = 1; i < VirtualServers.MAX; i++) {
            VirtualServers.VirtualServer v = next.byIndex(i);
            limit.set(i, v == null ? 0 : v.pool(pool));
        }
    }

    int capacity() {
        return peers.length;
    }

    /**
     * One past the highest slot ever taken: a loop over the peers stops here, not at the whole table. Free slots are
     * handed out lowest first and reused, so this stays near the most peers ever open at once. The agent's thread.
     */
    int used() {
        return used;
    }

    private int used;

    /** The peer in a slot; {@code null} for a free slot or one out of range. */
    @SuppressWarnings("unchecked")
    P get(int slot) {
        return slot >= 0 && slot < peers.length ? (P) peers[slot] : null;
    }

    /** Whether the peer still holds its slot, that is it has not been closed. */
    boolean holds(int slot, P peer) {
        return peers[slot] == peer;
    }

    /** A free slot for {@code default}; -1 when its pool is full. */
    int free() {
        return free(0);
    }

    /**
     * A free slot for virtual server {@code virtualServer}, which {@link #open(int, Object)} then takes; -1 when its
     * pool is full, counted as a refusal of that virtual server, or it has none.
     */
    int free(int virtualServer) {
        if (virtualServer < 0 || virtualServer >= VirtualServers.MAX || limit.get(virtualServer) == 0) {
            return -1;
        }
        if (openBy.get(virtualServer) >= limit.get(virtualServer) || freeCount == 0) {
            refusedBy.incrementAndGet(virtualServer);
            return -1;
        }
        offeredTo = virtualServer;
        return free[freeCount - 1];
    }

    /** Virtual server {@code virtualServer}'s pool; 0 for none. */
    int size(int virtualServer) {
        return virtualServer >= 0 && virtualServer < VirtualServers.MAX ? limit.get(virtualServer) : 0;
    }

    /** The open peers of virtual server {@code virtualServer}'s pool. */
    int open(int virtualServer) {
        return virtualServer >= 0 && virtualServer < VirtualServers.MAX ? openBy.get(virtualServer) : 0;
    }

    /** The peers refused since start because virtual server {@code virtualServer}'s pool was full. */
    long refused(int virtualServer) {
        return virtualServer >= 0 && virtualServer < VirtualServers.MAX ? refusedBy.get(virtualServer) : 0;
    }

    /** The virtual server whose pool holds {@code slot}. */
    int virtualServerOf(int slot) {
        return owner[slot];
    }

    /** The generation the next peer in a slot gets. */
    int generation(int slot) {
        return generations[slot];
    }

    /** Takes the slot {@link #free(int)} just offered, for the virtual server it was offered to. */
    void open(int slot, P peer) {
        if (freeCount == 0 || free[freeCount - 1] != slot) {
            throw new IllegalStateException("slot " + slot + " was not the one offered");
        }
        freeCount--;
        if (slot >= used) {
            used = slot + 1;
        }
        peers[slot] = peer;
        owner[slot] = offeredTo;
        open.incrementAndGet();
        openBy.incrementAndGet(offeredTo);
    }

    /** The peer's handshake is done and it belongs to this NAS index. */
    void established(int nas) {
        connectedNas.incrementAndGet(nas);
    }

    /**
     * Frees the slot of a peer, with the generation it was opened with and its NAS index (-1 before it was
     * established); the slot's next peer gets the next generation.
     *
     * @return false when the peer was closed already
     */
    boolean close(int slot, P peer, int generation, int nas) {
        if (peers[slot] != peer) {
            return false;
        }
        peers[slot] = null;
        if (nas >= 0) {
            connectedNas.decrementAndGet(nas);
        }
        generations[slot] = (generation + 1) & 0x7FFF_FFFF;
        open.decrementAndGet();
        openBy.decrementAndGet(owner[slot]);
        free[freeCount++] = slot;
        return true;
    }

    int open() {
        return open.get();
    }

    /** The established peers of a NAS index on the transports sharing the array. */
    int peersOf(int nas) {
        return connectedNas.get(nas);
    }

    /** Whether a NAS index has an established peer on any transport. */
    boolean connected(int nas) {
        return nas >= 0 && nas < connectedNas.length() && connectedNas.get(nas) > 0;
    }

    /**
     * The entries identified by certificate alone that a transport allows, by the virtual server whose listener a peer
     * reaches (ADR 0074): a peer is matched against its listener's only. Read at start, as these entries change with a
     * restart only.
     */
    record CertificateOnly(Map<Integer, List<NasClient>> byVirtualServer) {

        /** Virtual server {@code virtualServer}'s, in name order; empty for none. */
        List<NasClient> of(int virtualServer) {
            return byVirtualServer.getOrDefault(virtualServer, List.of());
        }
    }

    /** The certificate-only entries this transport allows ({@code allowed}, by name), split by virtual server. */
    static CertificateOnly certificateOnly(NasRegistry registry, Map<String, ?> allowed) {
        Map<Integer, List<NasClient>> by = new java.util.TreeMap<>();
        registry.clients().stream()
                .filter(NasClient::certificateOnly)
                .filter(n -> allowed.containsKey(n.name()))
                .sorted(Comparator.comparing(NasClient::name))
                .forEach(n -> by.computeIfAbsent(registry.virtualServerOf(n), k -> new java.util.ArrayList<>())
                        .add(n));
        by.replaceAll((k, list) -> List.copyOf(list));
        return new CertificateOnly(java.util.Collections.unmodifiableMap(by));
    }
}

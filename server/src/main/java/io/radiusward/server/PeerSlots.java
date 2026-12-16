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
 * <p>The slots are split into a range per virtual server, {@code default}'s first (ADR 0074): a peer takes a slot of its
 * listener's virtual server only, so a flood on one virtual server's port never takes another's. Each range counts its
 * open peers and the peers refused because it was full.
 */
final class PeerSlots<P> {

    private final Object[] peers;
    private final int[] generations;
    /** The virtual server each slot belongs to. */
    private final int[] owner;
    /** The first slot and the number of slots of each virtual server's range, by its index; 0 slots for none. */
    private final int[] start;

    private final int[] size;
    private final AtomicIntegerArray openBy;
    private final AtomicLongArray refusedBy;
    private final AtomicIntegerArray connectedNas;
    private final AtomicInteger open = new AtomicInteger();

    /** {@code default}'s range only, of {@code capacity} slots. */
    PeerSlots(int capacity, AtomicIntegerArray connectedNas) {
        this(Map.of(0, capacity), connectedNas);
    }

    /**
     * @param sizes the slots of each virtual server's range by its index
     * @param connectedNas established peers per NAS index of {@link RadsecLink#clients}, shared by the transports
     */
    PeerSlots(Map<Integer, Integer> sizes, AtomicIntegerArray connectedNas) {
        int virtualServers =
                sizes.keySet().stream().mapToInt(Integer::intValue).max().orElse(0) + 1;
        this.start = new int[virtualServers];
        this.size = new int[virtualServers];
        int capacity = 0;
        for (Map.Entry<Integer, Integer> e : new java.util.TreeMap<>(sizes).entrySet()) {
            start[e.getKey()] = capacity;
            size[e.getKey()] = e.getValue();
            capacity += e.getValue();
        }
        this.peers = new Object[capacity];
        this.generations = new int[capacity];
        this.owner = new int[capacity];
        for (int v = 0; v < virtualServers; v++) {
            java.util.Arrays.fill(owner, start[v], start[v] + size[v], v);
        }
        this.openBy = new AtomicIntegerArray(virtualServers);
        this.refusedBy = new AtomicLongArray(virtualServers);
        this.connectedNas = connectedNas;
    }

    /** The slots of every range for {@code default} and each virtual server with {@code pool}'s listeners. */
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

    int capacity() {
        return peers.length;
    }

    /** The peer in a slot; {@code null} for a free slot or one out of range. */
    @SuppressWarnings("unchecked")
    P get(int slot) {
        return slot >= 0 && slot < peers.length ? (P) peers[slot] : null;
    }

    /** Whether the peer still holds its slot, that is it has not been closed. */
    boolean holds(int slot, P peer) {
        return peers[slot] == peer;
    }

    /** The first free slot of {@code default}'s range; -1 when every one is taken. */
    int free() {
        return free(0);
    }

    /**
     * The first free slot of virtual server {@code virtualServer}'s range; -1 when every one is taken, counted as a
     * refusal of that virtual server, or it has no range.
     */
    int free(int virtualServer) {
        if (virtualServer < 0 || virtualServer >= size.length) {
            return -1;
        }
        int from = start[virtualServer];
        int to = from + size[virtualServer];
        for (int i = from; i < to; i++) {
            if (peers[i] == null) {
                return i;
            }
        }
        if (size[virtualServer] > 0) {
            refusedBy.incrementAndGet(virtualServer);
        }
        return -1;
    }

    /** The slots of virtual server {@code virtualServer}'s range; 0 for none. */
    int size(int virtualServer) {
        return virtualServer >= 0 && virtualServer < size.length ? size[virtualServer] : 0;
    }

    /** The open peers in virtual server {@code virtualServer}'s range. */
    int open(int virtualServer) {
        return virtualServer >= 0 && virtualServer < openBy.length() ? openBy.get(virtualServer) : 0;
    }

    /** The peers refused since start because virtual server {@code virtualServer}'s range was full. */
    long refused(int virtualServer) {
        return virtualServer >= 0 && virtualServer < refusedBy.length() ? refusedBy.get(virtualServer) : 0;
    }

    /** The virtual server whose range holds {@code slot}. */
    int virtualServerOf(int slot) {
        return owner[slot];
    }

    /** The generation the next peer in a slot gets. */
    int generation(int slot) {
        return generations[slot];
    }

    void open(int slot, P peer) {
        peers[slot] = peer;
        open.incrementAndGet();
        openBy.incrementAndGet(owner[slot]);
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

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

/**
 * The slots of one transport's peers, RadSec and plain TCP connections or DTLS associations, and the generation of
 * each: a route names a slot and the generation of the peer in it, so a reply for a peer that has gone never reaches
 * the one that took its slot. It also counts the open peers, and the established ones per NAS index in an array the
 * transports share (CoA goes to any). The agent thread writes; {@link #open()} and {@link #connected} are read from any.
 */
final class PeerSlots<P> {

    private final Object[] peers;
    private final int[] generations;
    private final AtomicIntegerArray connectedNas;
    private final AtomicInteger open = new AtomicInteger();

    /** @param connectedNas established peers per NAS index of {@link RadsecLink#clients}, shared by the transports */
    PeerSlots(int capacity, AtomicIntegerArray connectedNas) {
        this.peers = new Object[capacity];
        this.generations = new int[capacity];
        this.connectedNas = connectedNas;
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

    /** The first free slot; -1 when every slot is taken. */
    int free() {
        for (int i = 0; i < peers.length; i++) {
            if (peers[i] == null) {
                return i;
            }
        }
        return -1;
    }

    /** The generation the next peer in a slot gets. */
    int generation(int slot) {
        return generations[slot];
    }

    void open(int slot, P peer) {
        peers[slot] = peer;
        open.incrementAndGet();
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

    /** The entries identified by certificate alone that this transport allows, by name, for {@link RadsecPeers#nasOf}. */
    static List<NasClient> certificateOnly(NasRegistry registry, Map<String, ?> allowed) {
        return registry.clients().stream()
                .filter(NasClient::certificateOnly)
                .filter(n -> allowed.containsKey(n.name()))
                .sorted(Comparator.comparing(NasClient::name))
                .toList();
    }
}

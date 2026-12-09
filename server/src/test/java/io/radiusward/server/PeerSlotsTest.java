/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.concurrent.atomic.AtomicIntegerArray;
import org.junit.jupiter.api.Test;

class PeerSlotsTest {

    @Test
    void aFreedSlotGoesToTheNextPeerWithTheNextGeneration() {
        PeerSlots<String> slots = new PeerSlots<>(2, new AtomicIntegerArray(4));
        assertThat(slots.free()).isZero();
        int generation = slots.generation(0);
        slots.open(0, "first");
        slots.open(slots.free(), "second");
        assertThat(slots.free()).as("every slot taken").isEqualTo(-1);
        assertThat(slots.open()).isEqualTo(2);

        assertThat(slots.close(0, "first", generation, -1)).isTrue();
        assertThat(slots.close(0, "first", generation, -1)).as("closed already").isFalse();
        assertThat(slots.get(0)).isNull();
        assertThat(slots.free()).isZero();
        assertThat(slots.generation(0))
                .as("a reply routed to the old peer is stale")
                .isEqualTo(generation + 1);
        assertThat(slots.open()).isEqualTo(1);
    }

    @Test
    void theGenerationWrapsWithinThirtyOneBits() {
        PeerSlots<String> slots = new PeerSlots<>(1, new AtomicIntegerArray(1));
        slots.open(0, "peer");
        slots.close(0, "peer", Integer.MAX_VALUE, -1);
        assertThat(slots.generation(0)).isZero();
    }

    @Test
    void outOfRangeSlotsHoldNoPeer() {
        PeerSlots<String> slots = new PeerSlots<>(1, new AtomicIntegerArray(1));
        assertThat(slots.get(-1)).isNull();
        assertThat(slots.get(1)).isNull();
    }

    @Test
    void establishedPeersAreCountedPerNasAcrossTransports() {
        AtomicIntegerArray connectedNas = new AtomicIntegerArray(3);
        PeerSlots<String> tcp = new PeerSlots<>(2, connectedNas);
        PeerSlots<String> dtls = new PeerSlots<>(2, connectedNas);
        tcp.open(0, "tcp");
        tcp.established(2);
        dtls.open(0, "dtls");
        dtls.established(2);
        assertThat(tcp.connected(2)).isTrue();
        assertThat(tcp.connected(1)).isFalse();
        assertThat(tcp.connected(-1)).isFalse();
        assertThat(tcp.connected(3)).as("out of range").isFalse();

        tcp.close(0, "tcp", 0, 2);
        assertThat(dtls.connected(2)).as("still over DTLS").isTrue();
        dtls.close(0, "dtls", 0, 2);
        assertThat(dtls.connected(2)).isFalse();
    }
}

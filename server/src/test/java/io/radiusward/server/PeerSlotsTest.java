/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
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

    @Test
    void eachVirtualServerTakesSlotsOfItsOwnRangeOnly() {
        PeerSlots<String> slots = new PeerSlots<>(Map.of(0, 2, 3, 1), new AtomicIntegerArray(1));
        assertThat(slots.capacity()).isEqualTo(3);
        assertThat(slots.size(3)).isEqualTo(1);
        assertThat(slots.size(1)).as("no range").isZero();
        assertThat(slots.size(9)).as("unknown").isZero();

        int harbour = slots.free(3);
        assertThat(harbour).as("after default's").isEqualTo(2);
        assertThat(slots.virtualServerOf(harbour)).isEqualTo(3);
        slots.open(harbour, "venue");
        assertThat(slots.free(3)).as("harbour's range is full").isEqualTo(-1);
        assertThat(slots.refused(3)).isEqualTo(1);
        assertThat(slots.free(0)).as("default's slots stay free").isZero();
        assertThat(slots.refused(0)).isZero();
        assertThat(slots.free(1))
                .as("no range: nothing, and no refusal counted")
                .isEqualTo(-1);
        assertThat(slots.free(-1)).isEqualTo(-1);
        assertThat(slots.refused(1)).isZero();
        assertThat(slots.open(3)).isEqualTo(1);
        assertThat(slots.open(0)).isZero();
        assertThat(slots.open(9)).isZero();
        assertThat(slots.refused(9)).isZero();

        assertThat(slots.close(harbour, "venue", slots.generation(harbour), -1)).isTrue();
        assertThat(slots.open(3)).isZero();
        assertThat(slots.free(3)).isEqualTo(2);
    }

    @Test
    void sizesAreDefaultsAndEachVirtualServerWithListenersOfThePool() {
        VirtualServers servers = VirtualServers.from(
                io.radiusward.common.config.Config.of(Map.of(
                        "radsec.enabled", "true",
                        "virtual-server.harbour.accounting.port", "0",
                        "virtual-server.harbour.radsec.port", "0",
                        "virtual-server.harbour.radsec.connections", "8",
                        "virtual-server.marina.accounting.port", "0")),
                "127.0.0.1",
                0,
                -1);
        assertThat(PeerSlots.sizes(256, servers, ConnectionPool.STREAMS))
                .containsExactly(Map.entry(0, 256), Map.entry(1, 8));
        assertThat(PeerSlots.sizes(16, servers, ConnectionPool.DTLS))
                .as("default's only")
                .containsExactly(Map.entry(0, 16));
    }
}

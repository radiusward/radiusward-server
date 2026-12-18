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
    void eachVirtualServerHoldsNoMoreThanItsOwnPool() {
        PeerSlots<String> slots = new PeerSlots<>(Map.of(0, 2, 3, 1), new AtomicIntegerArray(1));
        assertThat(slots.capacity()).isEqualTo(3);
        assertThat(slots.size(3)).isEqualTo(1);
        assertThat(slots.size(1)).as("no pool").isZero();
        assertThat(slots.size(9)).as("unknown").isZero();

        int harbour = slots.free(3);
        slots.open(harbour, "venue");
        assertThat(slots.virtualServerOf(harbour)).isEqualTo(3);
        assertThat(slots.free(3)).as("harbour's pool is full").isEqualTo(-1);
        assertThat(slots.refused(3)).isEqualTo(1);
        int first = slots.free(0);
        assertThat(first).as("default's slots stay free").isNotNegative();
        assertThat(slots.refused(0)).isZero();
        assertThat(slots.free(1)).as("no pool: nothing, and no refusal counted").isEqualTo(-1);
        assertThat(slots.free(-1)).isEqualTo(-1);
        assertThat(slots.refused(1)).isZero();
        assertThat(slots.open(3)).isEqualTo(1);
        assertThat(slots.open(0)).isZero();
        assertThat(slots.open(9)).isZero();
        assertThat(slots.refused(9)).isZero();

        assertThat(slots.close(harbour, "venue", slots.generation(harbour), -1)).isTrue();
        assertThat(slots.open(3)).isZero();
        assertThat(slots.free(3)).as("its pool has room again").isNotNegative();
    }

    @Test
    void onlyTheSlotJustOfferedIsTaken() {
        PeerSlots<String> slots = new PeerSlots<>(2, new AtomicIntegerArray(1));
        int offered = slots.free();
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> slots.open(1 - offered, "stray"))
                .isInstanceOf(IllegalStateException.class);
        slots.open(offered, "first");
        assertThat(slots.get(offered)).isEqualTo("first");
    }

    /** S2: a reload resizes, adds and removes pools in the one table, which never grows. */
    @Test
    void aReloadResizesAddsAndRemovesPoolsInTheSameTable() {
        PeerSlots<String> slots = new PeerSlots<>(8, Map.of(0, 2, 1, 1), new AtomicIntegerArray(1));
        int a = slots.free(1);
        slots.open(a, "a");
        assertThat(slots.free(1)).isEqualTo(-1);

        slots.resize(
                servers(
                        "virtual-server.harbour.radsec.connections", "3",
                        "virtual-server.marina.radsec.port", "0",
                        "virtual-server.marina.radsec.connections", "2"),
                ConnectionPool.STREAMS);
        assertThat(slots.size(0)).as("default's stays").isEqualTo(2);
        assertThat(slots.size(1)).as("harbour's grown").isEqualTo(3);
        assertThat(slots.size(2)).as("marina's new").isEqualTo(2);
        slots.open(slots.free(1), "b");
        slots.open(slots.free(2), "m");
        assertThat(slots.capacity()).as("the same table").isEqualTo(8);

        slots.resize(servers("virtual-server.harbour.radsec.connections", "1"), ConnectionPool.STREAMS);
        assertThat(slots.open(1)).as("shrunk below its open peers: they stay").isEqualTo(2);
        assertThat(slots.free(1)).as("no new ones until they fall below it").isEqualTo(-1);
        assertThat(slots.size(2)).as("marina removed").isZero();
        assertThat(slots.free(2)).isEqualTo(-1);
        slots.close(a, "a", slots.generation(a), -1);
        assertThat(slots.free(1)).as("still at its pool").isEqualTo(-1);
    }

    /** harbour (1), and marina (2) when it has keys, both with RadSec ports. */
    private static VirtualServers servers(String... keys) {
        Map<String, String> settings = new java.util.HashMap<>(Map.of(
                "radsec.enabled", "true",
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.radsec.port", "0"));
        for (int i = 0; i < keys.length; i += 2) {
            settings.put(keys[i], keys[i + 1]);
        }
        if (settings.keySet().stream().anyMatch(k -> k.startsWith("virtual-server.marina."))) {
            settings.put("virtual-server.marina.accounting.port", "0");
        }
        return VirtualServers.from(io.radiusward.common.config.Config.of(settings), "127.0.0.1", 0, -1);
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

    /** Loops over the peers stop at the highest slot taken, which reuse keeps near the most open at once. */
    @Test
    void theSlotsUsedStayNearTheMostPeersOpenAtOnce() {
        PeerSlots<String> slots = new PeerSlots<>(ConnectionPool.TABLE, Map.of(0, 100), new AtomicIntegerArray(1));
        assertThat(slots.used()).isZero();
        int a = slots.free();
        slots.open(a, "a");
        int b = slots.free();
        slots.open(b, "b");
        int c = slots.free();
        slots.open(c, "c");
        assertThat(slots.used()).isEqualTo(3);
        for (int round = 0; round < 1_000; round++) { // connections come and go
            slots.close(b, "b", slots.generation(b), -1);
            b = slots.free();
            slots.open(b, "b");
        }
        assertThat(slots.used()).as("a freed slot is taken again first").isEqualTo(3);
        assertThat(slots.capacity()).isEqualTo(ConnectionPool.TABLE);
    }
}

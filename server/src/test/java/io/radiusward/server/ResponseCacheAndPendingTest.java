/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetSocketAddress;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

class ResponseCacheAndPendingTest {

    @Test
    void cacheStatesAndExpiry() {
        ResponseCache cache = new ResponseCache();
        long key = ResponseCache.key(0x0A000001, 1812, 7, 11, 22);
        assertThat(cache.get(key)).isEqualTo(ResponseCache.MISSING);
        cache.put(key, ResponseCache.PENDING, 100);
        cache.put(key, ResponseCache.COMMITTED, 300); // refreshed later
        cache.evict(150);
        assertThat(cache.get(key))
                .as("older ring entry must not evict the newer state")
                .isEqualTo(ResponseCache.COMMITTED);
        cache.evict(300);
        assertThat(cache.get(key)).isEqualTo(ResponseCache.MISSING);
        for (int i = 0; i < 5000; i++) {
            cache.put(ResponseCache.key(i, 1, 1, i, i), ResponseCache.PENDING, 1000 + i);
        }
        assertThat(cache.size()).isEqualTo(5000);
        cache.evict(3500);
        assertThat(cache.size()).isEqualTo(2499);
        cache.remove(ResponseCache.key(4999, 1, 1, 4999, 4999));
        assertThat(cache.size()).isEqualTo(2498);
        assertThat(ResponseCache.key(1, 2, 3, 4, 5)).isNotEqualTo(ResponseCache.key(1, 2, 4, 4, 5));
        long corr = (0x3FFF_FFFFL << 32) | 12345;
        long value = ResponseCache.pendingOf(corr);
        assertThat(ResponseCache.state(value)).isEqualTo(ResponseCache.PENDING);
        assertThat(ResponseCache.correlationId(value)).isEqualTo(corr);
        assertThat(ResponseCache.state(ResponseCache.COMMITTED)).isEqualTo(ResponseCache.COMMITTED);
    }

    @Test
    void pendingSlotsAndGenerations() {
        PendingTable table = new PendingTable(2);
        InetSocketAddress from = new InetSocketAddress("127.0.0.1", 1000);
        long a = table.allocate(1, 10, from, null, 5, true);
        long b = table.allocate(2, 11, from, null, 6, false);
        assertThat(table.allocate(3, 12, from, null, 7, false)).isEqualTo(-1);
        int slotA = table.slotOf(a);
        assertThat(table.identifier(slotA)).isEqualTo(5);
        assertThat(table.withMessageAuthenticator(slotA)).isTrue();
        assertThat(table.cacheKey(slotA)).isEqualTo(1);
        table.release(slotA);
        assertThat(table.slotOf(a)).as("released").isEqualTo(-1);
        long c = table.allocate(4, 13, from, null, 8, false);
        assertThat((int) c).as("slot reused").isEqualTo(slotA);
        assertThat(table.slotOf(a))
                .as("old generation does not match the reused slot")
                .isEqualTo(-1);
        assertThat(table.slotOf(c)).isEqualTo(slotA);
        assertThat(table.slotOf(b)).isGreaterThanOrEqualTo(0);
        assertThat(table.slotOf(-5)).isEqualTo(-1);
        assertThat(table.size()).isEqualTo(2);
    }

    @Test
    void theCacheShrinksOnceABurstHasExpired() {
        ResponseCache cache = new ResponseCache();
        long idle = cache.capacity();
        int burst = 200_000;
        for (int i = 0; i < burst; i++) {
            cache.put(ResponseCache.key(i, 1812, i & 0xFF, i, ~i), ResponseCache.COMMITTED, 1_000 + i);
        }
        long full = cache.capacity();
        assertThat(full).isGreaterThan(burst * 3L);
        cache.evict(1_000 + burst - 1_001); // a thousand entries left
        assertThat(cache.size()).isEqualTo(1_000);
        for (int i = 0; i < 20; i++) {
            cache.evict(1_000 + burst - 1_001); // one halving of the ring per sweep
        }
        assertThat(cache.capacity()).as("from %d", full).isLessThan(full / 50);
        for (int i = burst - 1_000; i < burst; i++) {
            assertThat(cache.get(ResponseCache.key(i, 1812, i & 0xFF, i, ~i)))
                    .as("the entries still live survive the shrinking")
                    .isEqualTo(ResponseCache.COMMITTED);
        }
        cache.evict(1_000 + burst);
        for (int i = 0; i < 20; i++) {
            cache.evict(1_000 + burst);
        }
        assertThat(cache.size()).isZero();
        assertThat(cache.capacity()).as("back to its starting size").isLessThanOrEqualTo(idle + 2 * 1024);
        cache.put(1, ResponseCache.PENDING, 5_000_000);
        cache.evict(4_000_000);
        assertThat(cache.get(1)).isEqualTo(ResponseCache.PENDING);
    }

    @Test
    void storedCommands() {
        PendingTable table = new PendingTable(2);
        int slot = (int) table.allocate(1, 1, null, null, 1, false);
        UnsafeBuffer command = new UnsafeBuffer(new byte[2048]);
        command.putByte(0, (byte) 42);
        assertThat(table.command(slot, command, 0, 100)).isTrue();
        assertThat(table.commandLength(slot)).isEqualTo(100);
        assertThat(table.commands(slot).getByte(table.commandOffset(slot))).isEqualTo((byte) 42);
        assertThat(table.command(slot, command, 0, PendingTable.COMMAND_CAPACITY + 1))
                .isFalse();
        assertThat(table.commandLength(slot)).as("too large: nothing kept").isZero();
    }

    @Test
    void storageIsAllocatedForTheSlotsInUseOnly() {
        PendingTable table = new PendingTable(16_384);
        assertThat(table.chunks()).as("nothing before the first request").isZero();
        UnsafeBuffer command = new UnsafeBuffer(new byte[PendingTable.COMMAND_CAPACITY]);
        UnsafeBuffer attr = new UnsafeBuffer(new byte[] {33, 3, 0});
        int[] slots = new int[PendingTable.CHUNK + 10];
        for (int i = 0; i < slots.length; i++) {
            slots[i] = (int) table.allocate(i + 1, 1, null, null, i & 0xFF, false);
            command.putInt(0, i);
            command.putInt(PendingTable.COMMAND_CAPACITY - 4, ~i);
            assertThat(table.command(slots[i], command, 0, PendingTable.COMMAND_CAPACITY))
                    .isTrue();
            attr.putByte(2, (byte) i);
            assertThat(table.addProxyState(slots[i], attr, 0, 3)).isTrue();
        }
        assertThat(table.chunks())
                .as("two chunks for %d requests in flight", slots.length)
                .isEqualTo(2);
        for (int i = 0; i < slots.length; i++) {
            int s = slots[i];
            assertThat(table.commands(s).getInt(table.commandOffset(s))).isEqualTo(i);
            assertThat(table.commands(s).getInt(table.commandOffset(s) + PendingTable.COMMAND_CAPACITY - 4))
                    .as("the end of one command does not overlap the next")
                    .isEqualTo(~i);
            assertThat(table.proxyStates(s).getByte(table.proxyStateOffset(s) + 2))
                    .isEqualTo((byte) i);
        }
        for (int round = 0; round < 1_000; round++) {
            for (int s : slots) {
                table.release(s);
            }
            for (int i = 0; i < slots.length; i++) {
                slots[i] = (int) table.allocate(i + 1, 1, null, null, 1, false);
            }
        }
        assertThat(table.chunks()).as("released slots are reused first").isEqualTo(2);
    }

    @Test
    void aFullTableUsesEveryChunk() {
        PendingTable table = new PendingTable(PendingTable.CHUNK * 2 + 3);
        for (int i = 0; i < table.capacity(); i++) {
            assertThat(table.allocate(i + 1, 1, null, null, 1, false)).isNotNegative();
        }
        assertThat(table.allocate(0, 1, null, null, 1, false)).as("full").isEqualTo(-1);
        assertThat(table.chunks()).isEqualTo(3);
        int last = table.capacity() - 1;
        UnsafeBuffer command = new UnsafeBuffer(new byte[PendingTable.COMMAND_CAPACITY]);
        assertThat(table.command(last, command, 0, PendingTable.COMMAND_CAPACITY))
                .as("the last, smaller chunk holds a full command")
                .isTrue();
    }

    @Test
    void proxyStateCapacity() {
        PendingTable table = new PendingTable(1);
        int slot = (int) table.allocate(1, 1, null, null, 1, false);
        UnsafeBuffer attr = new UnsafeBuffer(new byte[255]);
        attr.putByte(0, (byte) 33);
        attr.putByte(1, (byte) 200);
        assertThat(table.addProxyState(slot, attr, 0, 200)).isTrue();
        assertThat(table.addProxyState(slot, attr, 0, 100)).isFalse();
        assertThat(table.proxyStateLength(slot)).isEqualTo(200);
    }
}

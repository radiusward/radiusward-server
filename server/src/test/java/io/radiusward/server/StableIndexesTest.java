/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;

/** Indexes kept across reloads: never given twice, and refused past the limit rather than wrapped. */
class StableIndexesTest {

    @Test
    void newKeysTakeTheNextIndexesInKeyOrderAndKeptKeysKeepTheirs() {
        StableIndexes start = StableIndexes.of(List.of("tcp:pier", "radsec:hotel"), StableIndexes.NONE, "entries");
        assertThat(start.index("radsec:hotel")).isZero();
        assertThat(start.index("tcp:pier")).isEqualTo(1);
        StableIndexes next = StableIndexes.of(List.of("tcp:pier", "dtls:lobby"), start, "entries");
        assertThat(next.index("tcp:pier")).isEqualTo(1);
        assertThat(next.index("dtls:lobby")).isEqualTo(2);
        assertThat(next.index("radsec:hotel"))
                .as("removed: kept, never given again")
                .isZero();
        assertThat(next.key(0)).isEqualTo("radsec:hotel");
        assertThat(next.key(3)).isNull();
        assertThat(next.key(-1)).isNull();
        assertThat(next.index("tcp:nowhere")).isEqualTo(-1);
        assertThat(next.size()).isEqualTo(3);
    }

    @Test
    void aReloadWithNothingNewKeepsTheSameTable() {
        StableIndexes start = StableIndexes.of(List.of("a", "b"), StableIndexes.NONE, "entries");
        assertThat(StableIndexes.of(List.of("b"), start, "entries")).isSameAs(start);
        assertThat(StableIndexes.of(List.of(), start, "entries")).isSameAs(start);
    }

    @Test
    void theLastIndexIsGivenAndOneMoreIsRefusedWithoutChangingAnything() {
        List<String> keys = new ArrayList<>(IntStream.range(0, StableIndexes.MAX - 1)
                .mapToObj(i -> String.format("k%05d", i))
                .toList());
        StableIndexes almost = StableIndexes.of(keys, StableIndexes.NONE, "entries");
        StableIndexes full = StableIndexes.of(List.of("last"), almost, "entries");
        assertThat(full.index("last")).isEqualTo(StableIndexes.MAX - 1);
        assertThat(full.size()).isEqualTo(StableIndexes.MAX);
        assertThat(StableIndexes.of(List.of("last", "k00000"), full, "entries"))
                .as("known keys only: still fine at the limit")
                .isSameAs(full);
        assertThatThrownBy(() -> StableIndexes.of(List.of("one-more"), full, "TACACS+ devices"))
                .hasMessageContaining("more than 65535 TACACS+ devices given an index since start")
                .hasMessageContaining("restart the RADIUS server");
        assertThat(full.index("one-more")).isEqualTo(-1);
    }

    @Test
    void aConnectionClosesWhenItsEntryIsGoneMovedOrReaddressedButNotForANewSecret() {
        NasClient hotel = new NasClient("hotel", 1, 0x0A000000, 24, new byte[] {1}, null, null, null, 0, null, null);
        assertThat(StableIndexes.movedOrGone(hotel, 1, null, -1)).isTrue();
        assertThat(StableIndexes.movedOrGone(hotel, 1, hotel, 2)).isTrue();
        assertThat(StableIndexes.movedOrGone(
                        hotel,
                        1,
                        new NasClient("hotel", 1, 0x0A000100, 24, new byte[] {1}, null, null, null, 0, null, null),
                        1))
                .isTrue();
        assertThat(StableIndexes.movedOrGone(hotel, 1, hotel.withSecret(new byte[] {2}), 1))
                .isFalse();
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.cluster.node;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/** What a log purge keeps: for the members, and for an exporter that takes over a sink at its checkpoint. */
class LogPurgerTest {

    private static final long NONE = Long.MAX_VALUE; // no required sink holds the log

    private static LogPurger.Bounds bounds(long exportFloor, long memberFloor, Long... snapshots) {
        return LogPurger.bounds(new TreeSet<>(List.of(snapshots)), exportFloor, memberFloor);
    }

    @Test
    void withEverythingCaughtUpTheSecondLatestSnapshotBounds() {
        LogPurger.Bounds b = bounds(NONE, 5_000, 1_000L, 2_000L, 3_000L);
        assertThat(b.log()).isEqualTo(2_000);
        assertThat(b.snapshots())
                .as("the first snapshot goes, the last two stay")
                .isEqualTo(2_000);
        assertThat(b.reason()).isEqualTo("second-latest snapshot");
        assertThat(bounds(3_500, 5_000, 1_000L, 2_000L, 3_000L))
                .as("a sink beyond the second-latest snapshot changes nothing")
                .isEqualTo(b);
    }

    /**
     * A required sink more than two snapshots behind: the exporter that takes it over loads the snapshot below its
     * checkpoint and reads the log from there. Purging up to the checkpoint, and every snapshot but the last two,
     * left it neither.
     */
    @Test
    void aSinkFarBehindKeepsTheSnapshotBelowItsCheckpointAndTheLogFromThere() {
        LogPurger.Bounds b = bounds(1_700, 5_000, 1_000L, 2_000L, 3_000L, 4_000L);
        assertThat(b.snapshots()).as("the snapshot at 1000 is the exporter's").isEqualTo(1_000);
        assertThat(b.log())
                .as("and the log from it, not from the checkpoint at 1700")
                .isEqualTo(1_000);
        assertThat(b.reason()).isEqualTo("slowest required sink");

        LogPurger.Bounds exact = bounds(2_000, 5_000, 1_000L, 2_000L, 3_000L, 4_000L);
        assertThat(exact.snapshots())
                .as("a checkpoint exactly at a snapshot: that one")
                .isEqualTo(2_000);
        assertThat(exact.log()).isEqualTo(2_000);
    }

    @Test
    void aSinkBehindEverySnapshotKeepsTheWholeLog() {
        LogPurger.Bounds b = bounds(500, 5_000, 1_000L, 2_000L, 3_000L);
        assertThat(b.log())
                .as("the exporter starts empty and reads from the start")
                .isZero();
        assertThat(b.snapshots()).as("no snapshot is purged either").isZero();
        assertThat(b.reason()).isEqualTo("slowest required sink");
    }

    @Test
    void aMemberBehindBoundsTheLogButNotTheSnapshots() {
        LogPurger.Bounds b = bounds(NONE, 1_200, 1_000L, 2_000L, 3_000L);
        assertThat(b.log()).isEqualTo(1_200);
        assertThat(b.snapshots())
                .as("it catches up from the log, not from an old snapshot")
                .isEqualTo(2_000);
        assertThat(b.reason()).isEqualTo("slowest member");
        assertThat(bounds(1_700, 0, 1_000L, 2_000L, 3_000L).log())
                .as("a member that never reported: nothing purged")
                .isZero();
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.cluster.service;

import static io.radiusward.cluster.service.AccountingStateMachine.STATUS_START;
import static io.radiusward.cluster.service.AccountingStateMachine.STATUS_STOP;
import static io.radiusward.cluster.service.AccountingStateMachine.SWEEP_MAX_IDLE;
import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** A sweep closes at most {@link AccountingStateMachine#SWEEP_MAX_IDLE} idle sessions (state version 9, ADR 0072). */
class BoundedSweepTest {

    private static final int NAS = 7;
    private static final long T = 1_000_000;
    private static final long IDLE = 7_200_000; // the default idle timeout

    private static AccountingStateMachine machine(int version, int sessions) {
        AccountingStateMachine sm = new AccountingStateMachine(
                AccountingStateMachine.Settings.defaults(sessions + 100).withSupportedVersion(version));
        for (int m = 0; m < 3; m++) {
            sm.reportMemberVersion(m, version, 3, false);
        }
        assertThat(sm.atLeast(version)).isTrue();
        return sm;
    }

    /** {@code n} sessions started at the same time, which therefore all go idle at the same time. */
    private static void open(AccountingStateMachine sm, int n) {
        for (int i = 1; i <= n; i++) {
            MachineEvents.apply(sm, i, ~i, i, 1, NAS, STATUS_START, 0, 0, T / 1000, 0, 0, T);
        }
    }

    @Test
    void aMassExpiryIsClosedOverSeveralSweeps() {
        int n = 2 * SWEEP_MAX_IDLE + SWEEP_MAX_IDLE / 2;
        AccountingStateMachine sm = machine(9, n);
        open(sm, n);
        List<Integer> closedPerSweep = new ArrayList<>();
        int[] closed = {0};
        sm.sessionListener((slot, cause, now) -> {
            assertThat(cause).isEqualTo(AccountingStateMachine.SessionListener.CAUSE_IDLE_TIMEOUT);
            closed[0]++;
        });

        long now = T + IDLE;
        do {
            closed[0] = 0;
            assertThat(sm.sweep(now)).isEqualTo(closed[0]);
            closedPerSweep.add(closed[0]);
            now += AccountingService.SWEEP_AGAIN_MS;
        } while (sm.sweepIncomplete());

        assertThat(closedPerSweep).containsExactly(SWEEP_MAX_IDLE, SWEEP_MAX_IDLE, SWEEP_MAX_IDLE / 2);
        assertThat(sm.expired()).isEqualTo(n);
        assertThat(sm.store().size()).isZero();
        assertThat(sm.sweep(now)).as("nothing left").isZero();
        assertThat(sm.sweepIncomplete()).isFalse();
    }

    @Test
    void expiredTombstonesAreNotCountedAgainstTheLimit() {
        int idle = SWEEP_MAX_IDLE + 10;
        int stopped = 500;
        AccountingStateMachine sm = machine(9, idle + stopped);
        open(sm, idle);
        for (int i = 1; i <= stopped; i++) {
            long s = 1_000_000 + i;
            MachineEvents.apply(sm, s, ~s, s, 1, NAS, STATUS_START, 0, 0, T / 1000, 0, 0, T);
            MachineEvents.apply(sm, s, ~s, s, 2, NAS, STATUS_STOP, 0, 10, T / 1000 + 10, 0, 0, T + 10_000);
        }
        assertThat(sm.sweep(T + IDLE))
                .as("the limit of idle sessions, and every expired tombstone")
                .isEqualTo(SWEEP_MAX_IDLE + stopped);
        assertThat(sm.sweepIncomplete()).isTrue();
        assertThat(sm.sweep(T + IDLE + AccountingService.SWEEP_AGAIN_MS)).isEqualTo(10);
        assertThat(sm.sweepIncomplete()).isFalse();
        assertThat(sm.store().size()).isZero();
    }

    @Test
    void beforeVersionNineOneSweepClosesEverything() {
        int n = SWEEP_MAX_IDLE + SWEEP_MAX_IDLE / 2;
        AccountingStateMachine sm = machine(8, n);
        open(sm, n);
        assertThat(sm.sweep(T + IDLE)).isEqualTo(n);
        assertThat(sm.sweepIncomplete()).isFalse();
        assertThat(sm.store().size()).isZero();
    }

    @Test
    void membersSweepingTheSameLogEndInTheSameState() {
        int n = SWEEP_MAX_IDLE + 1234;
        AccountingStateMachine a = machine(AccountingStateMachine.STATE_VERSION, n);
        AccountingStateMachine b = machine(AccountingStateMachine.STATE_VERSION, n);
        open(a, n);
        open(b, n);
        for (long now = T + IDLE; a.sweepIncomplete() || now == T + IDLE; now += AccountingService.SWEEP_AGAIN_MS) {
            a.sweep(now);
            b.sweep(now);
            assertThat(b.digest()).isEqualTo(a.digest());
            assertThat(b.store().size()).isEqualTo(a.store().size());
        }
        assertThat(a.store().size()).isZero();
    }

    private static AccountingStateMachine restored(AccountingStateMachine from, int version, int sessions) {
        List<byte[]> messages = new ArrayList<>();
        new SnapshotCodec().write(from, (buffer, offset, length) -> {
            byte[] copy = new byte[length];
            buffer.getBytes(offset, copy);
            messages.add(copy);
        });
        AccountingStateMachine sm = new AccountingStateMachine(
                AccountingStateMachine.Settings.defaults(sessions + 100).withSupportedVersion(version));
        SnapshotCodec codec = new SnapshotCodec();
        for (byte[] m : messages) {
            codec.onMessage(sm, new org.agrona.concurrent.UnsafeBuffer(m), 0, m.length);
        }
        assertThat(codec.complete()).isTrue();
        assertThat(sm.atLeast(version)).isTrue();
        assertThat(sm.digest()).isEqualTo(from.digest());
        return sm;
    }

    /**
     * A member restored from a snapshot has its sessions packed from slot 0; one that ran on gives a new session the
     * slot it freed. Returns the outcomes of the same Interim on both after a sweep over its limit: the session the
     * two hold in different slots.
     */
    private static int[] interimAfterASweepOverTheLimit(int version) {
        int n = SWEEP_MAX_IDLE;
        AccountingStateMachine ran = machine(version, n + 1);
        long early = T - 3_600_000;
        MachineEvents.apply(ran, 1, ~1L, 1, 1, NAS, STATUS_START, 0, 0, early / 1000, 0, 0, early); // slot 0
        for (long i = 2; i <= n + 1; i++) {
            MachineEvents.apply(ran, i, ~i, i, 1, NAS, STATUS_START, 0, 0, T / 1000, 0, 0, T);
        }
        long first = early + IDLE;
        assertThat(ran.sweep(first)).as("the early one only: slot 0 is free").isEqualTo(1);
        AccountingStateMachine restored = restored(ran, version, n + 1);

        long z = Long.MAX_VALUE; // the largest key but one bit: a slot-ordered sweep closes it first on the one that
        // ran on
        long opened = first + 1_000;
        long sweep = opened + IDLE; // n + 1 idle sessions: one more than a sweep closes
        int[] outcomes = new int[2];
        int at = 0;
        for (AccountingStateMachine sm : List.of(ran, restored)) {
            MachineEvents.apply(sm, z, ~z, z, 1, NAS, STATUS_START, 0, 0, opened / 1000, 0, 0, opened);
            assertThat(sm.sweep(sweep)).isEqualTo(n);
            assertThat(sm.sweepIncomplete()).isTrue();
            outcomes[at++] = MachineEvents.apply(
                    sm, z, ~z, z, 2, NAS, AccountingStateMachine.STATUS_INTERIM, 0, 60, sweep / 1000, 0, 0, sweep + 50);
        }
        if (outcomes[0] == outcomes[1]) {
            assertThat(restored.digest()).isEqualTo(ran.digest());
            assertThat(restored.store().size()).isEqualTo(ran.store().size());
        }
        return outcomes;
    }

    @Test
    void aMemberRestoredFromASnapshotSweepsTheSameSessionsAsOneThatRanOn() {
        int[] outcomes = interimAfterASweepOverTheLimit(11);
        assertThat(outcomes[1]).as("the same outcome for the same event").isEqualTo(outcomes[0]);
    }

    /** The rule before state version 11, kept for logs applied with it: this is the fault version 11 ends. */
    @Test
    void beforeVersionElevenTheLowestSlotsAreClosedWhichARestoredMemberNumbersDifferently() {
        int[] outcomes = interimAfterASweepOverTheLimit(10);
        assertThat(outcomes[1]).isNotEqualTo(outcomes[0]);
    }

    @Test
    void fromVersionElevenTheSmallestKeysAreClosedInKeyOrder() {
        int n = SWEEP_MAX_IDLE + 500;
        AccountingStateMachine sm = machine(11, n);
        for (long i = n; i >= 1; i--) { // the largest keys in the lowest slots
            MachineEvents.apply(sm, i, ~i, i, 1, NAS, STATUS_START, 0, 0, T / 1000, 0, 0, T);
        }
        List<Long> closed = new ArrayList<>();
        sm.sessionListener((slot, cause, now) -> closed.add(sm.store().keyHi(slot)));

        assertThat(sm.sweep(T + IDLE)).isEqualTo(SWEEP_MAX_IDLE);
        assertThat(sm.sweepIncomplete()).isTrue();
        assertThat(closed).hasSize(SWEEP_MAX_IDLE).isSorted();
        assertThat(closed.get(0)).isEqualTo(1L);
        assertThat(closed.get(SWEEP_MAX_IDLE - 1)).isEqualTo((long) SWEEP_MAX_IDLE);

        closed.clear();
        assertThat(sm.sweep(T + IDLE + AccountingService.SWEEP_AGAIN_MS)).isEqualTo(500);
        assertThat(sm.sweepIncomplete()).isFalse();
        assertThat(closed).isSorted().first().isEqualTo(SWEEP_MAX_IDLE + 1L);
        assertThat(sm.store().size()).isZero();
        assertThat(sm.expired()).isEqualTo(n);
    }

    @Test
    void exactlyTheLimitIsOneCompleteSweepAndKeysAreOrderedUnsigned() {
        AccountingStateMachine sm = machine(11, SWEEP_MAX_IDLE);
        open(sm, SWEEP_MAX_IDLE - 1);
        MachineEvents.apply(sm, -1L, 0, 77, 1, NAS, STATUS_START, 0, 0, T / 1000, 0, 0, T); // the largest key, unsigned
        List<Long> closed = new ArrayList<>();
        sm.sessionListener((slot, cause, now) -> closed.add(sm.store().keyHi(slot)));
        assertThat(sm.sweep(T + IDLE)).isEqualTo(SWEEP_MAX_IDLE);
        assertThat(sm.sweepIncomplete()).as("none left").isFalse();
        assertThat(closed.get(closed.size() - 1))
                .as("0xFFFF… sorts last, not first")
                .isEqualTo(-1L);
        assertThat(sm.sweep(T + IDLE + 1)).isZero();
    }
}

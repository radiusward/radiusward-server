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

    /**
     * A NAS whose Interims carry neither Acct-Session-Time nor Event-Timestamp reports an idle session with the same
     * counters every time: no progress, so each is a duplicate. They still say the session is there. Returns how many
     * sessions the sweep after the idle timeout closed.
     */
    private static int sweptAfterInterimsWithoutProgress(int version) {
        AccountingStateMachine sm = machine(version, 10);
        MachineEvents.apply(sm, 1, ~1L, 1, 1, NAS, STATUS_START, 0, 0, 0, 0, 0, T);
        long now = T;
        for (int i = 2; i < 20; i++) { // every ten minutes, for three hours: longer than the idle timeout
            now += 600_000;
            assertThat(MachineEvents.apply(
                            sm, 1, ~1L, i, 1, NAS, AccountingStateMachine.STATUS_INTERIM, 0, 0, 0, 0, 0, now))
                    .isEqualTo(Outcomes.DUPLICATE);
        }
        assertThat(now - T).isGreaterThan(IDLE);
        return sm.sweep(now + 1_000);
    }

    @Test
    void anInterimWithoutProgressKeepsItsSessionFromIdlingOut() {
        assertThat(sweptAfterInterimsWithoutProgress(12))
                .as("reported ten minutes ago")
                .isZero();
    }

    /** The rule before state version 12, kept for logs applied with it: only progress counted as a sign of life. */
    @Test
    void beforeVersionTwelveASessionReportedWithoutProgressIdledOut() {
        assertThat(sweptAfterInterimsWithoutProgress(11)).isEqualTo(1);
    }

    @Test
    void aSessionNoLongerReportedStillIdlesOutAfterItsLastInterim() {
        AccountingStateMachine sm = machine(12, 10);
        MachineEvents.apply(sm, 1, ~1L, 1, 1, NAS, STATUS_START, 0, 0, 0, 0, 0, T);
        long last = T + 600_000;
        MachineEvents.apply(sm, 1, ~1L, 2, 1, NAS, AccountingStateMachine.STATUS_INTERIM, 0, 0, 0, 0, 0, last);
        assertThat(sm.sweep(T + IDLE + 1_000))
                .as("counted from the last Interim, not the Start")
                .isZero();
        assertThat(sm.sweep(last + IDLE + 1_000)).isEqualTo(1);

        // a stopped session is not brought back by a late Interim without progress
        MachineEvents.apply(sm, 2, ~2L, 3, 1, NAS, STATUS_START, 0, 0, 0, 0, 0, T);
        MachineEvents.apply(sm, 2, ~2L, 4, 1, NAS, AccountingStateMachine.STATUS_STOP, 0, 0, 0, 0, 0, T + 1_000);
        assertThat(MachineEvents.apply(
                        sm, 2, ~2L, 5, 1, NAS, AccountingStateMachine.STATUS_INTERIM, 0, 0, 0, 0, 0, T + 2_000))
                .isEqualTo(Outcomes.STALE);
    }

    /**
     * What an exporter's replica is told: it starts from a snapshot, and after a lease move another one goes on. Both
     * must hear the same sessions closed by each partial sweep, in the same order, or closures are exported twice or
     * never.
     */
    @Test
    void aRestoredMemberHearsTheSameClosuresInTheSameOrderOverSeveralSweeps() {
        int n = 2 * SWEEP_MAX_IDLE + 100;
        AccountingStateMachine ran = machine(AccountingStateMachine.STATE_VERSION, n + 10);
        long early = T - 3_600_000;
        for (long i = 1;
                i <= 50;
                i++) { // gone before the snapshot: fifty free slots at the bottom of the one that ran on
            MachineEvents.apply(ran, i, ~i, i, 1, NAS, STATUS_START, 0, 0, early / 1000, 0, 0, early);
        }
        for (long i = 51; i <= n; i++) {
            MachineEvents.apply(ran, i * 7919, ~i, i, 1, NAS, STATUS_START, 0, 0, T / 1000, 0, 0, T);
        }
        assertThat(ran.sweep(early + IDLE)).isEqualTo(50);
        AccountingStateMachine restored = restored(ran, AccountingStateMachine.STATE_VERSION, n + 10);

        List<List<Long>> heard = new ArrayList<>();
        for (AccountingStateMachine sm : List.of(ran, restored)) {
            List<Long> closed = new ArrayList<>();
            sm.sessionListener((slot, cause, now) -> closed.add(sm.store().keyHi(slot)));
            long opened = early + IDLE + 1_000;
            for (long i = 1; i <= 50; i++) { // new sessions: in the freed slots here, after the others there
                long key = i * 104_729 + 3;
                MachineEvents.apply(sm, key, ~key, n + i, 1, NAS, STATUS_START, 0, 0, opened / 1000, 0, 0, opened);
            }
            long now = opened + IDLE;
            int sweeps = 0;
            do {
                closed.add(-1L); // a sweep's boundary
                sm.sweep(now);
                now += AccountingService.SWEEP_AGAIN_MS;
                sweeps++;
            } while (sm.sweepIncomplete());
            assertThat(sweeps).isEqualTo(3);
            assertThat(sm.store().size()).isZero();
            heard.add(closed);
        }
        assertThat(heard.get(1)).isEqualTo(heard.get(0));
        assertThat(restored.digest()).isEqualTo(ran.digest());
    }

    /** State version 12 on a member restored from a snapshot: a duplicate Interim moved last-seen there too. */
    @Test
    void lastSeenFromAnInterimWithoutProgressSurvivesASnapshot() {
        AccountingStateMachine ran = machine(12, 10);
        MachineEvents.apply(ran, 1, ~1L, 1, 1, NAS, STATUS_START, 0, 0, 0, 0, 0, T);
        long reported = T + IDLE - 60_000; // just before it would idle out
        assertThat(MachineEvents.apply(
                        ran, 1, ~1L, 2, 1, NAS, AccountingStateMachine.STATUS_INTERIM, 0, 0, 0, 0, 0, reported))
                .isEqualTo(Outcomes.DUPLICATE);
        AccountingStateMachine restored = restored(ran, 12, 10);
        for (AccountingStateMachine sm : List.of(ran, restored)) {
            assertThat(sm.sweep(T + IDLE + 1_000)).as("seen a minute ago").isZero();
            assertThat(sm.sweep(reported + IDLE + 1_000)).isEqualTo(1);
        }
        assertThat(restored.digest()).isEqualTo(ran.digest());
    }
}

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
        AccountingStateMachine a = machine(9, n);
        AccountingStateMachine b = machine(9, n);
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
}

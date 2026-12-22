/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.cluster.service;

import static io.radiusward.cluster.service.AccountingStateMachine.CLOSE_CLOSED;
import static io.radiusward.cluster.service.AccountingStateMachine.CLOSE_NOT_OPEN;
import static io.radiusward.cluster.service.AccountingStateMachine.CLOSE_UNSUPPORTED;
import static io.radiusward.cluster.service.AccountingStateMachine.RESERVATION_DENIED;
import static io.radiusward.cluster.service.AccountingStateMachine.RESERVATION_GRANTED;
import static io.radiusward.cluster.service.AccountingStateMachine.STATUS_INTERIM;
import static io.radiusward.cluster.service.AccountingStateMachine.STATUS_START;
import static io.radiusward.cluster.service.AccountingStateMachine.STATUS_STOP;
import static io.radiusward.cluster.service.SimultaneousUseTest.A;
import static io.radiusward.cluster.service.SimultaneousUseTest.B;
import static io.radiusward.cluster.service.SimultaneousUseTest.TTL;
import static io.radiusward.cluster.service.SimultaneousUseTest.USER;
import static io.radiusward.cluster.service.SimultaneousUseTest.event;
import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.protocol.MessageHeaderEncoder;
import io.radiusward.protocol.SessionCloseEncoder;
import java.util.ArrayList;
import java.util.List;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/** An operator closes a session its NAS no longer has (state version 13, ADR 0082). */
class SessionCloseTest {

    static AccountingStateMachine v13() {
        AccountingStateMachine sm = new AccountingStateMachine(AccountingStateMachine.Settings.defaults(100)
                .withSupportedVersion(13)
                .withMaxReservations(100));
        for (int m = 0; m < 3; m++) {
            sm.reportMemberVersion(m, 13, 3, false);
        }
        assertThat(sm.atLeast(13)).isTrue();
        return sm;
    }

    @Test
    void closingAnOpenSessionFreesItsUsersPlaceAndTellsTheExporter() {
        AccountingStateMachine sm = v13();
        List<int[]> closed = new ArrayList<>();
        sm.sessionListener((slot, cause, now) -> closed.add(new int[] {slot, cause}));
        event(sm, 1, STATUS_START, USER, A, 1_000);
        assertThat(sm.reserve(USER, B, 1, TTL, 2_000))
                .as("one device allowed, A online")
                .isEqualTo(RESERVATION_DENIED);
        int slot = sm.store().find(1, ~1);

        assertThat(sm.closeSession(1, ~1, 3_000)).isEqualTo(CLOSE_CLOSED);
        assertThat(sm.store().find(1, ~1))
                .as("removed, as the idle timeout does")
                .isNegative();
        assertThat(closed).hasSize(1);
        assertThat(closed.getFirst()).containsExactly(slot, AccountingStateMachine.SessionListener.CAUSE_OPERATOR);
        assertThat(sm.reserve(USER, B, 1, TTL, 4_000))
                .as("the user's place is free")
                .isEqualTo(RESERVATION_GRANTED);
        assertThat(sm.expired()).as("not counted as an idle timeout").isZero();

        assertThat(sm.closeSession(1, ~1, 5_000)).as("closed already").isEqualTo(CLOSE_NOT_OPEN);
        assertThat(sm.closeSession(9, ~9, 5_000)).as("never known").isEqualTo(CLOSE_NOT_OPEN);
        assertThat(closed).hasSize(1);
    }

    @Test
    void aStoppedSessionIsNotOpenAndALaterInterimOpensAClosedOneAgain() {
        AccountingStateMachine sm = v13();
        event(sm, 2, STATUS_START, USER, A, 1_000);
        event(sm, 2, STATUS_STOP, USER, A, 2_000);
        assertThat(sm.closeSession(2, ~2, 3_000))
                .as("its Stop came: nothing to close")
                .isEqualTo(CLOSE_NOT_OPEN);

        event(sm, 3, STATUS_START, USER, A, 1_000);
        assertThat(sm.closeSession(3, ~3, 3_000)).isEqualTo(CLOSE_CLOSED);
        event(sm, 3, STATUS_INTERIM, USER, A, 60_000);
        int slot = sm.store().find(3, ~3);
        assertThat(slot)
                .as("the NAS had it after all: open again, as after an idle timeout")
                .isNotNegative();
        assertThat(sm.store().state(slot)).isEqualTo(SessionStore.ACTIVE);
    }

    @Test
    void beforeVersionThirteenNothingChanges() {
        AccountingStateMachine old = new AccountingStateMachine(AccountingStateMachine.Settings.defaults(100)
                .withSupportedVersion(12)
                .withMaxReservations(100));
        for (int m = 0; m < 3; m++) {
            old.reportMemberVersion(m, 12, 3, false);
        }
        event(old, 1, STATUS_START, USER, A, 1_000);
        long digest = old.digest();
        assertThat(old.closeSession(1, ~1, 2_000)).isEqualTo(CLOSE_UNSUPPORTED);
        assertThat(old.store().find(1, ~1)).as("still open").isNotNegative();
        assertThat(old.digest()).isEqualTo(digest);

        AccountingStateMachine mixed = new AccountingStateMachine(
                AccountingStateMachine.Settings.defaults(100).withSupportedVersion(13));
        mixed.reportMemberVersion(0, 13, 3, false);
        mixed.reportMemberVersion(1, 13, 3, false);
        mixed.reportMemberVersion(2, 12, 3, false);
        assertThat(mixed.closeSession(1, ~1, 2_000))
                .as("one member runs older code: not active yet")
                .isEqualTo(CLOSE_UNSUPPORTED);
    }

    @Test
    void appliedFromTheLogTheSameOnEveryMember() {
        AccountingStateMachine a = v13();
        AccountingStateMachine b = v13();
        UnsafeBuffer buffer = new UnsafeBuffer(new byte[64]);
        new SessionCloseEncoder()
                .wrapAndApplyHeader(buffer, 0, new MessageHeaderEncoder())
                .correlationId(42)
                .sessionKeyHi(4)
                .sessionKeyLo(~4);
        for (AccountingStateMachine sm : List.of(a, b)) {
            event(sm, 4, STATUS_START, USER, A, 1_000);
            LogApplier applier = new LogApplier(sm);
            assertThat(applier.apply(buffer, 0, 100, 2_000)).isEqualTo(LogApplier.SESSION_CLOSE);
            assertThat(applier.closeResult()).isEqualTo(CLOSE_CLOSED);
            assertThat(applier.closeRequest().correlationId()).isEqualTo(42);
            assertThat(applier.apply(buffer, 0, 200, 3_000)).isEqualTo(LogApplier.SESSION_CLOSE);
            assertThat(applier.closeResult())
                    .as("a retransmitted close finds nothing")
                    .isEqualTo(CLOSE_NOT_OPEN);
        }
        assertThat(a.digest())
                .as("deterministic: the same state on every member")
                .isEqualTo(b.digest());
        AccountingStateMachine c = v13();
        event(c, 4, STATUS_START, USER, A, 1_000);
        assertThat(c.digest()).as("the close is part of the digest").isNotEqualTo(a.digest());
    }
}

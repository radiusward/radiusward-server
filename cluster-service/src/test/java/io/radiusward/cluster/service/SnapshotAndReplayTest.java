/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.cluster.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

class SnapshotAndReplayTest {

    private static List<byte[]> snapshot(AccountingStateMachine sm) {
        List<byte[]> messages = new ArrayList<>();
        new SnapshotCodec().write(sm, (buffer, offset, length) -> {
            byte[] copy = new byte[length];
            buffer.getBytes(offset, copy);
            messages.add(copy);
        });
        return messages;
    }

    private static AccountingStateMachine restore(List<byte[]> messages) {
        AccountingStateMachine sm = new AccountingStateMachine(AccountingStateMachine.Settings.defaults(1_000_000));
        SnapshotCodec codec = new SnapshotCodec();
        for (byte[] m : messages) {
            codec.onMessage(sm, new UnsafeBuffer(m), 0, m.length);
        }
        assertThat(codec.complete()).isTrue();
        return sm;
    }

    @Test
    void roundTripPreservesStateAndBehaviour() {
        Random random = new Random(7);
        List<DuplicatesPropertyTest.Event> events = DuplicatesPropertyTest.cleanStream(random, 2_000);
        AccountingStateMachine original = DuplicatesPropertyTest.run(events);
        MachineEvents.apply(
                original, 0, 0, 11, 12, 1, AccountingStateMachine.STATUS_ACCOUNTING_ON, 0, 0, 0, 0, 0, 5_000_000);
        original.timerScheduled(true);

        List<byte[]> messages = snapshot(original);
        assertThat(messages.size()).as("chunked").isGreaterThan(3);
        AccountingStateMachine restored = restore(messages);

        assertThat(restored.digest()).isEqualTo(original.digest());
        assertThat(restored.applied()).isEqualTo(original.applied());
        assertThat(restored.duplicates()).isEqualTo(original.duplicates());
        assertThat(restored.store().size()).isEqualTo(original.store().size());
        assertThat(restored.store().activeCount()).isEqualTo(original.store().activeCount());
        assertThat(restored.window().size()).isEqualTo(original.window().size());
        assertThat(restored.timerScheduled()).isTrue();

        // every event replayed after restore is a duplicate or stale on both
        for (DuplicatesPropertyTest.Event e : events.subList(events.size() - 200, events.size())) {
            int a = MachineEvents.apply(
                    original,
                    e.session(),
                    e.session() * 7,
                    e.session() * 31 + e.status(),
                    e.sessionTime(),
                    e.nas(),
                    e.status(),
                    AccountingStateMachine.FLAG_SESSION_TIME,
                    e.sessionTime(),
                    0,
                    e.octets(),
                    0,
                    6_000_000);
            int b = MachineEvents.apply(
                    restored,
                    e.session(),
                    e.session() * 7,
                    e.session() * 31 + e.status(),
                    e.sessionTime(),
                    e.nas(),
                    e.status(),
                    AccountingStateMachine.FLAG_SESSION_TIME,
                    e.sessionTime(),
                    0,
                    e.octets(),
                    0,
                    6_000_000);
            assertThat(b).isEqualTo(a).isNotEqualTo(Outcomes.APPLIED);
        }
        assertThat(restored.applied()).isEqualTo(original.applied());
        assertThat(MachineEvents.apply(
                        original,
                        0,
                        0,
                        11,
                        12,
                        1,
                        AccountingStateMachine.STATUS_ACCOUNTING_ON,
                        0,
                        0,
                        0,
                        0,
                        0,
                        5_100_000))
                .isEqualTo(Outcomes.DUPLICATE);
        assertThat(MachineEvents.apply(
                        restored,
                        0,
                        0,
                        11,
                        12,
                        1,
                        AccountingStateMachine.STATUS_ACCOUNTING_ON,
                        0,
                        0,
                        0,
                        0,
                        0,
                        5_100_000))
                .isEqualTo(Outcomes.DUPLICATE);
    }

    @Test
    void snapshotMidStreamThenReplayEqualsContinuousRun() {
        List<DuplicatesPropertyTest.Event> events = DuplicatesPropertyTest.cleanStream(new Random(3), 1_000);
        int half = events.size() / 2;
        AccountingStateMachine continuous = DuplicatesPropertyTest.run(events);

        AccountingStateMachine first = DuplicatesPropertyTest.run(events.subList(0, half));
        AccountingStateMachine resumed = restore(snapshot(first));
        long now = 1_000 + half * 10L;
        for (DuplicatesPropertyTest.Event e : events.subList(half, events.size())) {
            now += 10;
            MachineEvents.apply(
                    resumed,
                    e.session(),
                    e.session() * 7,
                    e.session() * 31 + e.status(),
                    e.sessionTime(),
                    e.nas(),
                    e.status(),
                    AccountingStateMachine.FLAG_SESSION_TIME,
                    e.sessionTime(),
                    0,
                    e.octets(),
                    0,
                    now);
        }
        assertThat(resumed.digest()).isEqualTo(continuous.digest());
        assertThat(resumed.store().size()).isEqualTo(continuous.store().size());
        assertThat(resumed.sweep(100_000_000)).isEqualTo(continuous.sweep(100_000_000));
        assertThat(resumed.digest()).isEqualTo(continuous.digest());
    }

    @Test
    void idleTimeoutPerNasEntrySurvivesASnapshot() {
        AccountingStateMachine sm = new AccountingStateMachine(AccountingStateMachine.Settings.defaults(1_000));
        MachineEvents.apply(sm, 1, 1, 11, 0, 5, AccountingStateMachine.STATUS_START, 0, 0, 0, 0, 0, 15, 1_000);
        MachineEvents.apply(sm, 2, 2, 21, 0, 5, AccountingStateMachine.STATUS_START, 0, 0, 0, 0, 0, 0, 1_000);
        AccountingStateMachine restored = restore(snapshot(sm));
        assertThat(restored.store().idleMinutes(restored.store().find(1, 1))).isEqualTo(15);
        assertThat(restored.store().idleMinutes(restored.store().find(2, 2))).isZero();
        assertThat(restored.sweep(1_000 + 15 * 60_000))
                .as("only the 15-minute session")
                .isEqualTo(1);
    }

    @Test
    void activeVersionAndMemberReportsSurviveASnapshot() {
        int b = StateVersions.BASELINE;
        AccountingStateMachine sm = new AccountingStateMachine(AccountingStateMachine.Settings.defaults(1_000), b + 1);
        for (int m = 0; m < 3; m++) { // as MemberLogPosition does: position and version together
            sm.export().memberPosition(m, 100);
            sm.reportMemberVersion(m, b + 1, 3, m == 0); // member 0 holds: no automatic activation
        }
        List<byte[]> held = snapshot(sm);
        AccountingStateMachine restored = restoreWith(held, b + 1);
        assertThat(restored.versions().held()).isTrue();
        assertThat(restored.versions().lowestSupported()).isEqualTo(b + 1);
        assertThat(restored.versions().active()).isEqualTo(b);
        assertThat(restoreWith(held, b).versions().active())
                .as("before activation, older code can still read it: rollback possible")
                .isEqualTo(b);

        assertThat(sm.activateVersion(b + 1)).isEqualTo(StateVersions.ACTIVATED);
        List<byte[]> activated = snapshot(sm);
        assertThat(restoreWith(activated, b + 1).atLeast(b + 1)).isTrue();
        assertThat(restoreWith(activated, b + 1).digest()).isEqualTo(sm.digest());
        assertThatThrownBy(() -> restoreWith(activated, b))
                .as("after activation, older code must not load it")
                .isInstanceOf(StateVersions.UnsupportedStateVersionException.class);
    }

    private static AccountingStateMachine restoreWith(List<byte[]> messages, int supported) {
        AccountingStateMachine sm =
                new AccountingStateMachine(AccountingStateMachine.Settings.defaults(1_000_000), supported);
        SnapshotCodec codec = new SnapshotCodec();
        for (byte[] m : messages) {
            codec.onMessage(sm, new UnsafeBuffer(m), 0, m.length);
        }
        assertThat(codec.complete()).isTrue();
        return sm;
    }

    @Test
    void identicalStreamsGiveIdenticalDigests() {
        List<DuplicatesPropertyTest.Event> events = DuplicatesPropertyTest.cleanStream(new Random(11), 3_000);
        assertThat(DuplicatesPropertyTest.run(events).digest())
                .isEqualTo(DuplicatesPropertyTest.run(new ArrayList<>(events)).digest());
    }

    @Test
    void emptyAndCorruptSnapshots() {
        AccountingStateMachine empty = new AccountingStateMachine(AccountingStateMachine.Settings.defaults(10));
        assertThat(restore(snapshot(empty)).store().size()).isZero();

        List<byte[]> messages =
                snapshot(DuplicatesPropertyTest.run(DuplicatesPropertyTest.cleanStream(new Random(1), 600)));
        messages.remove(1); // lose a session chunk
        assertThatThrownBy(() -> restore(messages)).hasMessageContaining("snapshot incomplete");
    }

    /**
     * A store as a long-running member has it: sessions with free slots between them filling whole chunks exactly,
     * more exact keys than one chunk holds, and reservations with expired ones between the live. A member restored
     * from its snapshot holds the same and goes on the same.
     */
    @Test
    void fullChunksFreeSlotsAndReservationHolesSurviveASnapshot() {
        AccountingStateMachine original = new AccountingStateMachine(AccountingStateMachine.Settings.defaults(100_000));
        for (int m = 0; m < 3; m++) {
            original.reportMemberVersion(m, AccountingStateMachine.STATE_VERSION, 3, false);
        }
        long early = 1_000_000;
        long late = early + 3_600_000;
        int kept =
                3 * SnapshotCodec.SESSIONS_PER_CHUNK; // exactly three chunks of sessions once the early ones are gone
        for (long i = 1; i <= 2L * kept; i++) { // every other one early: free slots between the ones that stay
            long at = i % 2 == 0 ? late : early;
            MachineEvents.apply(
                    original, i, ~i, i, 1, 7, AccountingStateMachine.STATUS_START, 0, 0, at / 1000, 0, 0, at);
        }
        int reservations = SnapshotCodec.RESERVATIONS_PER_CHUNK + 40;
        for (int i = 0; i < reservations; i++) { // every third one short-lived: holes once the sweep has run
            long ttl = i % 3 == 0 ? 1_000 : 36_000_000;
            assertThat(original.reserve(50_000L + i, 60_000L + i, 1, ttl, late))
                    .isEqualTo(AccountingStateMachine.RESERVATION_GRANTED);
        }
        long sweep = early + 7_200_000 + 1_000; // the early sessions idle out, the short reservations end
        assertThat(original.sweep(sweep)).isEqualTo(kept);
        assertThat(original.store().size()).isEqualTo(kept);
        for (int i = 0;
                i < 2 * SnapshotCodec.KEYS_PER_CHUNK + 5;
                i++) { // exact keys only, still in their window: two chunks and a few
            MachineEvents.apply(
                    original,
                    0,
                    0,
                    900_000L + i,
                    13,
                    1_000 + i,
                    AccountingStateMachine.STATUS_ACCOUNTING_ON,
                    0,
                    0,
                    0,
                    0,
                    0,
                    sweep);
        }
        assertThat(original.window().size()).isGreaterThan(2 * SnapshotCodec.KEYS_PER_CHUNK);

        assertThat(original.store().highWater()).as("free slots below it").isEqualTo(2 * kept);
        assertThat(original.reservations().size())
                .isLessThan(reservations)
                .isGreaterThan(SnapshotCodec.RESERVATIONS_PER_CHUNK / 2);

        List<byte[]> messages = snapshot(original);
        AccountingStateMachine restored = new AccountingStateMachine(AccountingStateMachine.Settings.defaults(100_000));
        SnapshotCodec codec = new SnapshotCodec();
        for (byte[] m : messages) {
            assertThat(codec.complete())
                    .as("not complete before its last message")
                    .isFalse();
            codec.onMessage(restored, new UnsafeBuffer(m), 0, m.length);
        }
        assertThat(codec.complete()).isTrue();

        assertThat(restored.digest()).isEqualTo(original.digest());
        assertThat(restored.store().size()).isEqualTo(kept);
        assertThat(restored.store().activeCount()).isEqualTo(original.store().activeCount());
        assertThat(restored.window().size()).isEqualTo(original.window().size());
        assertThat(restored.reservations().size())
                .isEqualTo(original.reservations().size());
        assertThat(restored.atLeast(AccountingStateMachine.STATE_VERSION)).isTrue();

        // both go on alike: known and gone sessions, a known exact key, live and ended reservations, a later sweep
        long now = sweep + 10_000;
        for (AccountingStateMachine sm : List.of(original, restored)) {
            assertThat(MachineEvents.apply(
                            sm, 2, ~2L, 2, 1, 7, AccountingStateMachine.STATUS_START, 0, 0, late / 1000, 0, 0, now))
                    .as("a session that stayed")
                    .isEqualTo(Outcomes.DUPLICATE);
            assertThat(MachineEvents.apply(
                            sm,
                            0,
                            0,
                            900_000L,
                            13,
                            1_000,
                            AccountingStateMachine.STATUS_ACCOUNTING_ON,
                            0,
                            0,
                            0,
                            0,
                            0,
                            now))
                    .as("an exact key of the first chunk")
                    .isEqualTo(Outcomes.DUPLICATE);
            assertThat(MachineEvents.apply(
                            sm,
                            0,
                            0,
                            900_000L + 2 * SnapshotCodec.KEYS_PER_CHUNK + 4,
                            13,
                            1_000 + 2 * SnapshotCodec.KEYS_PER_CHUNK + 4,
                            AccountingStateMachine.STATUS_ACCOUNTING_ON,
                            0,
                            0,
                            0,
                            0,
                            0,
                            now))
                    .as("and of the last, partial one")
                    .isEqualTo(Outcomes.DUPLICATE);
            assertThat(sm.reserve(50_001L, 70_000L, 1, 60_000, now))
                    .as("a live reservation still holds the user's one place")
                    .isEqualTo(AccountingStateMachine.RESERVATION_DENIED);
            assertThat(sm.reserve(50_000L, 70_000L, 1, 60_000, now))
                    .as("an ended one does not")
                    .isEqualTo(AccountingStateMachine.RESERVATION_GRANTED);
            assertThat(sm.sweep(late + 7_200_000 + 1_000))
                    .as("the rest idle out")
                    .isEqualTo(kept);
        }
        assertThat(restored.digest()).isEqualTo(original.digest());
        assertThat(restored.reservations().size())
                .isEqualTo(original.reservations().size());
    }
}

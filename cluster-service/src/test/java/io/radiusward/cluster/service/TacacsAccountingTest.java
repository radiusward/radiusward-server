/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.cluster.service;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.protocol.MessageHeaderEncoder;
import io.radiusward.protocol.TacacsAccountingEncoder;
import java.util.ArrayList;
import java.util.List;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/** TACACS+ accounting records in the replicated state (state version 10, ADR 0070). */
class TacacsAccountingTest {

    static final long RECORD_HI = 0x7ac0_0000_0000_0001L;
    static final long RECORD_LO = 0x0000_0000_0000_00a1L;

    static AccountingStateMachine v10() {
        AccountingStateMachine sm = new AccountingStateMachine(
                AccountingStateMachine.Settings.defaults(100).withSupportedVersion(10));
        for (int m = 0; m < 3; m++) {
            sm.reportMemberVersion(m, 10, 3, false);
        }
        assertThat(sm.atLeast(10)).isTrue();
        return sm;
    }

    /** A {@code TacacsAccounting} command in {@code buffer}; its length. */
    static int command(UnsafeBuffer buffer, long correlationId, long keyHi, long keyLo) {
        TacacsAccountingEncoder e = new TacacsAccountingEncoder()
                .wrapAndApplyHeader(buffer, 0, new MessageHeaderEncoder())
                .correlationId(correlationId)
                .serverId(1)
                .deviceId(1001)
                .recordKeyHi(keyHi)
                .recordKeyLo(keyLo)
                .flags((short) 0x04)
                .authenMethod((short) 6)
                .privilegeLevel((short) 15)
                .authenType((short) 1)
                .authenService((short) 1);
        byte[] user = "alice".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        e.putUser(user, 0, user.length);
        e.putPort(new byte[0], 0, 0);
        e.putRemoteAddress(new byte[0], 0, 0);
        byte[] args = "\u000ctask_id=4321".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        e.putArguments(args, 0, args.length);
        e.virtualServer(""); // default's
        return MessageHeaderEncoder.ENCODED_LENGTH + e.encodedLength();
    }

    @Test
    void aRecordIsKeptOnceAndARetransmissionIsADuplicate() {
        AccountingStateMachine sm = v10();
        long digest = sm.digest();
        assertThat(sm.tacacsAccounting(RECORD_HI, RECORD_LO, 1, 1_000)).isEqualTo(Outcomes.APPLIED);
        assertThat(sm.digest()).as("part of the state digest").isNotEqualTo(digest);
        long afterFirst = sm.digest();
        assertThat(sm.tacacsAccounting(RECORD_HI, RECORD_LO, 1, 2_000)).isEqualTo(Outcomes.DUPLICATE);
        assertThat(sm.digest()).as("a duplicate changes nothing kept").isEqualTo(afterFirst);
        assertThat(sm.tacacsAccounting(RECORD_HI, RECORD_LO + 1, 1, 3_000))
                .as("another record of the same task: a later WATCHDOG")
                .isEqualTo(Outcomes.APPLIED);
        assertThat(sm.applied()).isEqualTo(2);
        assertThat(sm.duplicates()).isEqualTo(1);
    }

    @Test
    void beforeVersion10NothingChanges() {
        AccountingStateMachine old = new AccountingStateMachine(
                AccountingStateMachine.Settings.defaults(100).withSupportedVersion(9));
        long digest = old.digest();
        assertThat(old.tacacsAccounting(RECORD_HI, RECORD_LO, 1, 1_000))
                .isEqualTo(AccountingStateMachine.TACACS_UNSUPPORTED);
        assertThat(old.digest()).isEqualTo(digest);
        assertThat(old.applied()).isZero();
        assertThat(old.window().size()).isZero();

        LogApplier applier = new LogApplier(old);
        UnsafeBuffer buffer = new UnsafeBuffer(new byte[256]);
        command(buffer, 5, RECORD_HI, RECORD_LO);
        assertThat(applier.apply(buffer, 0, 1, 1_000)).isEqualTo(LogApplier.TACACS_ACCOUNTING);
        assertThat(applier.tacacsResult()).isEqualTo(AccountingStateMachine.TACACS_UNSUPPORTED);
        assertThat(old.timerScheduled()).as("not even the sweep timer").isFalse();
    }

    @Test
    void appliedFromTheLogAndKeptAcrossASnapshotAndTheWindow() {
        AccountingStateMachine sm = v10();
        LogApplier applier = new LogApplier(sm);
        UnsafeBuffer buffer = new UnsafeBuffer(new byte[256]);
        int length = command(buffer, 77, RECORD_HI, RECORD_LO);
        assertThat(length).isPositive();
        assertThat(applier.apply(buffer, 0, 1, 1_000)).isEqualTo(LogApplier.TACACS_ACCOUNTING);
        assertThat(applier.tacacsResult()).isEqualTo(Outcomes.APPLIED);
        assertThat(applier.tacacsRecord().correlationId()).isEqualTo(77);
        assertThat(applier.tacacsRecord().deviceId()).isEqualTo(1001);

        List<byte[]> messages = new ArrayList<>();
        new SnapshotCodec().write(sm, (b, offset, n) -> {
            byte[] copy = new byte[n];
            b.getBytes(offset, copy);
            messages.add(copy);
        });
        AccountingStateMachine restored = v10();
        SnapshotCodec codec = new SnapshotCodec();
        for (byte[] m : messages) {
            codec.onMessage(restored, new UnsafeBuffer(m), 0, m.length);
        }
        assertThat(codec.complete()).isTrue();
        assertThat(restored.digest()).isEqualTo(sm.digest());
        assertThat(restored.tacacsAccounting(RECORD_HI, RECORD_LO, 1, 2_000))
                .as("a retransmission after a snapshot is still a duplicate")
                .isEqualTo(Outcomes.DUPLICATE);

        long window = AccountingStateMachine.Settings.defaults(100).exactKeyWindowMs();
        sm.sweep(1_000 + window + 1);
        assertThat(sm.tacacsAccounting(RECORD_HI, RECORD_LO, 1, 1_000 + window + 2))
                .as("past the exact-key window the key is gone, like RADIUS's")
                .isEqualTo(Outcomes.APPLIED);
    }

    /** A required sink's checkpoint at {@code position}, blocking once more than {@code maxLagBytes} behind. */
    private static void checkpoint(LogApplier applier, AccountingStateMachine sm, long position, long now) {
        UnsafeBuffer buffer = new UnsafeBuffer(new byte[256]);
        byte[] name = new byte[ExportState.NAME_LENGTH];
        System.arraycopy("pg".getBytes(java.nio.charset.StandardCharsets.US_ASCII), 0, name, 0, 2);
        new io.radiusward.protocol.ExportCheckpointEncoder()
                .wrapAndApplyHeader(buffer, 0, new MessageHeaderEncoder())
                .correlationId(7)
                .putSinkName(name, 0)
                .memberId(0)
                .epoch(sm.export().count() == 0 ? 0 : sm.export().epoch(0))
                .position(position)
                .lastEventTime(now)
                .leaseTimeoutMs(10_000)
                .required((short) 1)
                .maxLagBytes(150)
                .maxLagMs(0)
                .onMaxLag(io.radiusward.protocol.OnMaxLag.BLOCK);
        assertThat(applier.apply(buffer, 0, position, now)).isEqualTo(LogApplier.EXPORT_CHECKPOINT);
    }

    /** Like RADIUS accounting (ADR 0017): nothing is acknowledged that a required sink cannot keep up with. */
    @Test
    void aRequiredSinkTooFarBehindRefusesRecords() {
        AccountingStateMachine sm = v10();
        LogApplier applier = new LogApplier(sm);
        UnsafeBuffer buffer = new UnsafeBuffer(new byte[256]);
        checkpoint(applier, sm, 100, 1_000);
        command(buffer, 1, RECORD_HI, RECORD_LO);
        assertThat(applier.apply(buffer, 0, 200, 2_000)).isEqualTo(LogApplier.TACACS_ACCOUNTING);
        assertThat(applier.tacacsResult()).as("100 bytes behind, limit 150").isEqualTo(Outcomes.APPLIED);
        command(buffer, 2, RECORD_HI + 1, RECORD_LO);
        applier.apply(buffer, 0, 300, 3_000);
        assertThat(applier.tacacsResult()).as("200 bytes behind").isEqualTo(Outcomes.REJECTED_EXPORT_LAG);
        assertThat(sm.window().size()).as("not recorded").isEqualTo(1);
        long rejected = sm.rejected();
        assertThat(rejected).isEqualTo(1);

        checkpoint(applier, sm, 300, 4_000);
        applier.apply(buffer, 0, 400, 5_000);
        assertThat(applier.tacacsResult())
                .as("the sink caught up: sent again, recorded")
                .isEqualTo(Outcomes.APPLIED);
    }

    @Test
    void twoMembersApplyingTheSameLogStayIdentical() {
        AccountingStateMachine a = v10();
        AccountingStateMachine b = v10();
        LogApplier la = new LogApplier(a);
        LogApplier lb = new LogApplier(b);
        UnsafeBuffer buffer = new UnsafeBuffer(new byte[256]);
        for (int i = 0; i < 200; i++) {
            command(buffer, i, RECORD_HI + (i % 50), RECORD_LO);
            la.apply(buffer, 0, i, 1_000L * i);
            lb.apply(buffer, 0, i, 1_000L * i);
            la.claimSweepTimer();
            lb.claimSweepTimer();
        }
        assertThat(a.digest()).isEqualTo(b.digest());
        assertThat(a.applied()).isEqualTo(50);
        assertThat(a.duplicates()).isEqualTo(150);
    }
}

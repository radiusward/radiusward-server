/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.exporter;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.cluster.service.AccountingStateMachine;
import io.radiusward.export.Batch;
import io.radiusward.export.ExportEvent;
import io.radiusward.export.SessionSnapshot;
import io.radiusward.protocol.AccountingCommandEncoder;
import io.radiusward.protocol.MessageHeaderEncoder;
import java.util.UUID;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

class BatchBuilderTest {

    private final UnsafeBuffer buffer = new UnsafeBuffer(new byte[1024]);
    private long position;

    private void command(StateMachineReplica replica, long session, int status, long sessionTime, long now) {
        command(replica, session, status, sessionTime, 0, now);
    }

    /** {@code eventTimestamp} in seconds, 0 for none. */
    private void command(
            StateMachineReplica replica, long session, int status, long sessionTime, long eventTimestamp, long now) {
        command(replica, session, status, sessionTime, eventTimestamp, now, 7, "");
    }

    /** As above from a device behind NAT: {@code scope} is the command's nasId, 7 the configured entry. */
    private void command(
            StateMachineReplica replica,
            long session,
            int status,
            long sessionTime,
            long eventTimestamp,
            long now,
            int scope,
            String device) {
        command(replica, session, status, sessionTime, eventTimestamp, now, scope, device, "");
    }

    /** As above on a virtual server's port ({@code virtualServer}, empty for default; ADR 0074, V4b). */
    private void command(
            StateMachineReplica replica,
            long session,
            int status,
            long sessionTime,
            long eventTimestamp,
            long now,
            int scope,
            String device,
            String virtualServer) {
        AccountingCommandEncoder e = new AccountingCommandEncoder()
                .wrapAndApplyHeader(buffer, 0, new MessageHeaderEncoder())
                .correlationId(session)
                .serverId(1)
                .nasId(scope)
                .nasClientId(7)
                .sessionKeyHi(session)
                .sessionKeyLo(session)
                .exactKeyHi(session * 31 + status)
                .exactKeyLo(sessionTime)
                .statusType(status)
                .sessionTime(sessionTime)
                .eventTimestamp(eventTimestamp)
                .inputOctets(sessionTime * 10)
                .outputOctets(sessionTime * 20);
        e.flags()
                .clear()
                .sessionTimePresent(status != AccountingStateMachine.STATUS_START)
                .eventTimestampPresent(eventTimestamp != 0);
        e.sessionId("s" + session);
        e.putRawAttributes(new byte[] {1, 3, 'x'}, 0, 3);
        e.nasDevice(device);
        e.virtualServer(virtualServer);
        position += 128;
        replica.onSessionMessage(position, now, buffer, 0, MessageHeaderEncoder.ENCODED_LENGTH + e.encodedLength());
    }

    private StateMachineReplica replica(BatchBuilder builder, long start) {
        StateMachineReplica replica =
                StateMachineReplica.empty(AccountingStateMachine.Settings.defaults(1_000), builder);
        builder.attach(replica, start);
        return replica;
    }

    /** A TACACS+ accounting record (ADR 0070), as the RADIUS server writes it into the log. */
    private void tacacs(StateMachineReplica replica, long key, int flags, long now, String... args) {
        tacacsOf(replica, "", key, flags, now, args);
    }

    /** A record a device of {@code virtualServer} sent ({@code ""}: default's). */
    private void tacacsOf(
            StateMachineReplica replica, String virtualServer, long key, int flags, long now, String... args) {
        io.radiusward.protocol.TacacsAccountingEncoder e = new io.radiusward.protocol.TacacsAccountingEncoder()
                .wrapAndApplyHeader(buffer, 0, new MessageHeaderEncoder())
                .correlationId(key)
                .serverId(2)
                .deviceId(1001)
                .recordKeyHi(0x7ac)
                .recordKeyLo(key)
                .flags((short) flags)
                .authenMethod((short) 6)
                .privilegeLevel((short) 15)
                .authenType((short) 1)
                .authenService((short) 1);
        byte[] user = "alice".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        e.putUser(user, 0, user.length);
        byte[] port = "vty0".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        e.putPort(port, 0, port.length);
        e.putRemoteAddress(new byte[0], 0, 0);
        java.io.ByteArrayOutputStream raw = new java.io.ByteArrayOutputStream();
        for (String a : args) {
            byte[] b = a.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            raw.write(b.length);
            raw.writeBytes(b);
        }
        byte[] bytes = raw.toByteArray();
        e.putArguments(bytes, 0, bytes.length);
        e.virtualServer(virtualServer);
        position += 128;
        replica.onSessionMessage(position, now, buffer, 0, MessageHeaderEncoder.ENCODED_LENGTH + e.encodedLength());
    }

    @Test
    void committedTacacsRecordsAreExportedInEveryModeAndDuplicatesAreNot() {
        for (boolean events : new boolean[] {true, false}) {
            BatchBuilder builder = new BatchBuilder("pg", events);
            StateMachineReplica replica = replica(builder, 0);
            for (int m = 0; m < 3; m++) {
                replica.machine().reportMemberVersion(m, 10, 3, false); // TACACS+ accounting active
            }
            tacacs(replica, 1, io.radiusward.export.TacacsRecord.START, 1_000, "task_id=7", "service=shell");
            tacacs(replica, 1, io.radiusward.export.TacacsRecord.START, 2_000, "task_id=7", "service=shell");
            tacacs(replica, 2, io.radiusward.export.TacacsRecord.STOP, 3_000, "task_id=7", "elapsed_time=60");
            assertThat(builder.rows()).as("the duplicate is not exported").isEqualTo(2);

            Batch batch = builder.take(1);
            assertThat(batch.events()).isEmpty();
            assertThat(batch.tacacs()).hasSize(2);
            io.radiusward.export.TacacsRecord start = batch.tacacs().get(0);
            assertThat(start.eventId()).isEqualTo(new UUID(0x7ac, 1));
            assertThat(start.logPosition()).isEqualTo(position - 256);
            assertThat(start.commitTime()).isEqualTo(1_000);
            assertThat(start.deviceId()).isEqualTo(1001);
            assertThat(start.serverId()).isEqualTo(2);
            assertThat(start.user()).isEqualTo("alice");
            assertThat(start.port()).isEqualTo("vty0");
            assertThat(start.remoteAddress()).isEmpty();
            assertThat(start.privilegeLevel()).isEqualTo(15);
            assertThat(start.arguments()).containsExactly("task_id=7", "service=shell");
            assertThat(start.type()).isEqualTo("start");
            assertThat(batch.tacacs().get(1).argument("elapsed_time")).isEqualTo("60");
            assertThat(batch.lastEventTime()).isEqualTo(3_000);
            assertThat(builder.rows()).isZero();
        }
    }

    /** ADR 0074: a record names the virtual server whose listener its device reached; default's says so too. */
    @Test
    void aTacacsRecordCarriesItsVirtualServer() {
        BatchBuilder builder = new BatchBuilder("pg", true);
        StateMachineReplica replica = replica(builder, 0);
        for (int m = 0; m < 3; m++) {
            replica.machine().reportMemberVersion(m, 10, 3, false);
        }
        tacacsOf(replica, "harbour", 1, io.radiusward.export.TacacsRecord.START, 1_000, "task_id=7");
        tacacs(replica, 2, io.radiusward.export.TacacsRecord.START, 2_000, "task_id=8");
        Batch batch = builder.take(1);
        assertThat(batch.tacacs())
                .extracting(io.radiusward.export.TacacsRecord::virtualServer)
                .containsExactly("harbour", "default");
    }

    @Test
    void tacacsRecordsBeforeVersion10OrTheStartAreNotExported() {
        BatchBuilder builder = new BatchBuilder("pg", true);
        StateMachineReplica replica = replica(builder, 0);
        tacacs(replica, 1, io.radiusward.export.TacacsRecord.START, 1_000, "task_id=1");
        assertThat(builder.rows()).as("not committed before version 10").isZero();

        BatchBuilder later = new BatchBuilder("pg", true);
        StateMachineReplica again = replica(later, position + 128);
        for (int m = 0; m < 3; m++) {
            again.machine().reportMemberVersion(m, 10, 3, false);
        }
        tacacs(again, 2, io.radiusward.export.TacacsRecord.START, 2_000, "task_id=2");
        assertThat(later.rows()).as("at or below the start position").isZero();
        tacacs(again, 3, io.radiusward.export.TacacsRecord.START, 3_000, "task_id=3");
        assertThat(later.rows()).isEqualTo(1);
    }

    @Test
    void argumentsAreSplitAsWritten() {
        assertThat(BatchBuilder.arguments(new byte[] {3, 'a', '=', 'b', 2, 'c', '*'}))
                .containsExactly("a=b", "c*");
        assertThat(BatchBuilder.arguments(new byte[] {9, 'x'}))
                .as("a cut-off one")
                .containsExactly("x");
        assertThat(BatchBuilder.arguments(new byte[0])).isEmpty();
    }

    @Test
    void appliedEventsAndLatestSessionPerKey() {
        BatchBuilder builder = new BatchBuilder("pg", true);
        StateMachineReplica replica = replica(builder, 0);
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, 1_000);
        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 60, 61_000);
        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 60, 62_000); // duplicate
        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 30, 63_000); // stale
        command(replica, 2, AccountingStateMachine.STATUS_START, 0, 64_000);
        command(replica, 1, AccountingStateMachine.STATUS_STOP, 90, 91_000);

        Batch batch = builder.take(3);
        assertThat(batch.epoch()).isEqualTo(3);
        assertThat(batch.fromPosition()).isZero();
        assertThat(batch.toPosition()).isEqualTo(position);
        assertThat(batch.events())
                .extracting(ExportEvent::outcome)
                .containsExactly(
                        ExportEvent.EventOutcome.APPLIED,
                        ExportEvent.EventOutcome.APPLIED,
                        ExportEvent.EventOutcome.STALE,
                        ExportEvent.EventOutcome.APPLIED,
                        ExportEvent.EventOutcome.APPLIED);
        assertThat(batch.events().get(0).acctSessionId()).isEqualTo("s1");
        assertThat(batch.events().get(0).sessionTime()).isNull();
        assertThat(batch.events().get(0).rawAttributes()).containsExactly(1, 3, 'x');

        assertThat(batch.sessions()).hasSize(2);
        SessionSnapshot s1 = batch.sessions().stream()
                .filter(s -> s.sessionKey().equals(new UUID(1, 1)))
                .findFirst()
                .orElseThrow();
        assertThat(s1.state()).isEqualTo(SessionSnapshot.State.STOPPED);
        assertThat(s1.closeCause()).isEqualTo(SessionSnapshot.CloseCause.STOP);
        assertThat(s1.sessionTime()).isEqualTo(90);
        assertThat(s1.stoppedAt()).isEqualTo(91_000);
        assertThat(s1.projectionVersion()).isEqualTo(position);
        assertThat(builder.rows()).isZero();
    }

    @Test
    void accountingOnClosesTheNasSessions() {
        BatchBuilder builder = new BatchBuilder("pg", false);
        StateMachineReplica replica = replica(builder, 0);
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, 1_000);
        command(replica, 2, AccountingStateMachine.STATUS_START, 0, 1_000);
        builder.take(1);
        command(replica, 99, AccountingStateMachine.STATUS_ACCOUNTING_ON, 0, 5_000);

        Batch batch = builder.take(1);
        assertThat(batch.events()).as("mode sessions keeps no events").isEmpty();
        assertThat(batch.sessions()).hasSize(2).allSatisfy(s -> {
            assertThat(s.state()).isEqualTo(SessionSnapshot.State.STOPPED);
            assertThat(s.closeCause()).isEqualTo(SessionSnapshot.CloseCause.NAS_RESTART);
            assertThat(s.stoppedAt()).isEqualTo(5_000);
            assertThat(s.acctSessionId()).isNull();
        });
    }

    @Test
    void nothingAtOrBelowTheStartPositionIsExportedAgain() {
        BatchBuilder builder = new BatchBuilder("pg", true);
        StateMachineReplica replica = replica(builder, 256);
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, 1_000); // 128
        command(replica, 2, AccountingStateMachine.STATUS_START, 0, 1_000); // 256
        assertThat(builder.rows()).isZero();
        assertThat(builder.hasProgress()).isFalse();
        command(replica, 3, AccountingStateMachine.STATUS_START, 0, 1_000); // 384
        Batch batch = builder.take(1);
        assertThat(batch.fromPosition()).isEqualTo(256);
        assertThat(batch.events()).hasSize(1);
        assertThat(batch.events().get(0).acctSessionId()).isEqualTo("s3");
    }

    private static SessionSnapshot session(Batch batch, long session) {
        return batch.sessions().stream()
                .filter(s -> s.sessionKey().equals(new UUID(session, session)))
                .findFirst()
                .orElseThrow();
    }

    @Test
    void startTimeIsTheEventTimestampOfTheStartOrItsCommitTime() {
        BatchBuilder builder = new BatchBuilder("pg", false);
        StateMachineReplica replica = replica(builder, 0);
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, 1_780_000_000L, 1_780_000_002_500L);
        command(replica, 2, AccountingStateMachine.STATUS_START, 0, 0, 1_780_000_003_000L);
        Batch batch = builder.take(1);
        assertThat(session(batch, 1).startedAt()).isEqualTo(1_780_000_000_000L);
        assertThat(session(batch, 2).startedAt()).as("no Event-Timestamp").isEqualTo(1_780_000_003_000L);
    }

    @Test
    void interimWithoutStartCreatesTheSessionWithADerivedStartTime() {
        BatchBuilder builder = new BatchBuilder("pg", true);
        StateMachineReplica replica = replica(builder, 0);
        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 300, 1_780_000_300L, 1_780_000_301_000L);
        command(replica, 2, AccountingStateMachine.STATUS_INTERIM, 60, 0, 1_780_000_090_000L);
        Batch batch = builder.take(1);
        assertThat(batch.events()).extracting(ExportEvent::outcome).containsOnly(ExportEvent.EventOutcome.APPLIED);
        SessionSnapshot s1 = session(batch, 1);
        assertThat(s1.state()).isEqualTo(SessionSnapshot.State.ACTIVE);
        assertThat(s1.sessionTime()).isEqualTo(300);
        assertThat(s1.inputOctets()).isEqualTo(3000);
        assertThat(s1.startedAt()).as("event time minus session time").isEqualTo(1_780_000_000_000L);
        assertThat(session(batch, 2).startedAt())
                .as("commit time minus session time")
                .isEqualTo(1_780_000_030_000L);

        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 600, 1_780_000_600L, 1_780_000_601_000L);
        assertThat(session(builder.take(1), 1).startedAt())
                .as("later interims leave the start time alone")
                .isNull();
    }

    @Test
    void lateStartIsMergedKeepingTheProgressAndSettingTheStartTime() {
        BatchBuilder builder = new BatchBuilder("pg", true);
        StateMachineReplica replica = replica(builder, 0);
        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 300, 1_780_000_300L, 1_780_000_301_000L);
        builder.take(1);
        // the Start reached the cluster only now; the NAS stamped it 2 s later than the interim implies
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, 1_780_000_002L, 1_780_000_305_000L);

        Batch batch = builder.take(1);
        assertThat(batch.events()).singleElement().satisfies(e -> {
            assertThat(e.statusType()).isEqualTo(AccountingStateMachine.STATUS_START);
            assertThat(e.outcome()).isEqualTo(ExportEvent.EventOutcome.MERGED);
        });
        SessionSnapshot s = session(batch, 1);
        assertThat(s.state()).isEqualTo(SessionSnapshot.State.ACTIVE);
        assertThat(s.statusType()).as("still the interim's progress").isEqualTo(AccountingStateMachine.STATUS_INTERIM);
        assertThat(s.sessionTime()).isEqualTo(300);
        assertThat(s.inputOctets()).isEqualTo(3000);
        assertThat(s.outputOctets()).isEqualTo(6000);
        assertThat(s.startedAt()).as("the Start's own time wins").isEqualTo(1_780_000_002_000L);
        assertThat(s.lastReceivedAt()).isEqualTo(1_780_000_305_000L);
        assertThat(s.acctSessionId()).isEqualTo("s1");
        assertThat(s.projectionVersion()).isEqualTo(position);

        command(replica, 1, AccountingStateMachine.STATUS_START, 0, 1_780_000_002L, 1_780_000_306_000L);
        assertThat(builder.rows()).as("its retransmission is a duplicate").isZero();
    }

    @Test
    void lateStartWithoutEventTimestampKeepsTheDerivedStartTime() {
        BatchBuilder builder = new BatchBuilder("pg", false);
        StateMachineReplica replica = replica(builder, 0);
        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 60, 0, 61_000);
        builder.take(1);
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, 0, 62_000);
        SessionSnapshot s = session(builder.take(1), 1);
        assertThat(s.startedAt())
                .as("its commit time would be later than the real start")
                .isNull();
        assertThat(s.sessionTime()).isEqualTo(60);
    }

    @Test
    void lateStartAfterStopIsStaleHistoryOnly() {
        BatchBuilder builder = new BatchBuilder("pg", true);
        StateMachineReplica replica = replica(builder, 0);
        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 300, 1_780_000_300L, 301_000);
        command(replica, 1, AccountingStateMachine.STATUS_STOP, 600, 1_780_000_600L, 601_000);
        builder.take(1);
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, 1_780_000_000L, 602_000);
        Batch batch = builder.take(1);
        assertThat(batch.events()).extracting(ExportEvent::outcome).containsExactly(ExportEvent.EventOutcome.STALE);
        assertThat(batch.sessions()).as("the closed session is not touched").isEmpty();
    }

    @Test
    void startTimeIsCarriedToTheLatestSnapshotOfABatch() {
        BatchBuilder builder = new BatchBuilder("pg", false);
        StateMachineReplica replica = replica(builder, 0);
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, 1_780_000_000L, 1_000);
        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 60, 1_780_000_060L, 61_000);
        command(replica, 2, AccountingStateMachine.STATUS_START, 0, 1_780_000_000L, 1_000);
        command(replica, 99, AccountingStateMachine.STATUS_ACCOUNTING_ON, 0, 0, 70_000);
        Batch batch = builder.take(1);
        assertThat(session(batch, 1).statusType()).isEqualTo(AccountingStateMachine.STATUS_INTERIM);
        assertThat(session(batch, 1).startedAt()).isEqualTo(1_780_000_000_000L);
        assertThat(session(batch, 2).closeCause()).isEqualTo(SessionSnapshot.CloseCause.NAS_RESTART);
        assertThat(session(batch, 2).startedAt()).isEqualTo(1_780_000_000_000L);
    }

    @Test
    void interimOlderThanTheTombstoneWindowIsHistoryOnly() {
        BatchBuilder builder = new BatchBuilder("pg", true);
        StateMachineReplica replica = replica(builder, 0);
        // committed two hours after the NAS stamped it; the default tombstone window is one hour
        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 300, 1_780_000_300L, 1_780_007_500_000L);
        Batch batch = builder.take(1);
        assertThat(batch.events()).extracting(ExportEvent::outcome).containsExactly(ExportEvent.EventOutcome.STALE);
        assertThat(batch.sessions()).as("no session is created or reopened").isEmpty();
    }

    @Test
    void devicesBehindNatAreExportedWithTheEntryAndTheirIdentity() {
        BatchBuilder builder = new BatchBuilder("pg", true);
        StateMachineReplica replica = replica(builder, 0);
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, 1_780_000_000L, 1_000, 0x1111, "ap-1");
        command(replica, 2, AccountingStateMachine.STATUS_START, 0, 1_780_000_000L, 1_000, 0x2222, "ap-2");
        command(replica, 3, AccountingStateMachine.STATUS_START, 0, 1_780_000_000L, 1_000, 7, "");
        Batch batch = builder.take(1);
        assertThat(batch.events()).extracting(ExportEvent::nasId).containsOnly(7);
        assertThat(batch.events()).extracting(ExportEvent::nasDevice).containsExactly("ap-1", "ap-2", null);
        assertThat(session(batch, 1).nasId())
                .as("the configured entry, not the device scope")
                .isEqualTo(7);
        assertThat(session(batch, 1).nasDevice()).isEqualTo("ap-1");
        assertThat(session(batch, 3).nasDevice()).isNull();

        // ap-1 reboots: only its session closes
        command(replica, 99, AccountingStateMachine.STATUS_ACCOUNTING_ON, 0, 1_780_000_100L, 100_000, 0x1111, "ap-1");
        Batch closed = builder.take(1);
        assertThat(closed.sessions()).singleElement().satisfies(s -> {
            assertThat(s.sessionKey()).isEqualTo(new UUID(1, 1));
            assertThat(s.closeCause()).isEqualTo(SessionSnapshot.CloseCause.NAS_RESTART);
            assertThat(s.nasDevice()).as("kept by the sink").isNull();
        });
    }

    @Test
    void eventsAndSessionsNameTheirVirtualServer() {
        BatchBuilder builder = new BatchBuilder("pg", true);
        StateMachineReplica replica = replica(builder, 0);
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, 1_780_000_000L, 1_000, 7, "", "harbour");
        command(replica, 2, AccountingStateMachine.STATUS_START, 0, 1_780_000_000L, 1_000, 7, "", "");
        Batch batch = builder.take(1);
        assertThat(batch.events()).extracting(ExportEvent::virtualServer).containsExactly("harbour", "default");
        assertThat(session(batch, 1).virtualServer()).isEqualTo("harbour");
        assertThat(session(batch, 2).virtualServer()).as("empty: default's").isEqualTo("default");

        command(replica, 99, AccountingStateMachine.STATUS_ACCOUNTING_ON, 0, 1_780_000_100L, 100_000, 7, "", "harbour");
        Batch closed = builder.take(1);
        assertThat(closed.sessions())
                .as("a closure without an event of its own does not know it: the sink keeps its value")
                .allSatisfy(s -> assertThat(s.virtualServer()).isNull());
    }

    @Test
    void aClosureInTheSameBatchKeepsWhatTheStartKnew() {
        BatchBuilder builder = new BatchBuilder("pg", true);
        StateMachineReplica replica = replica(builder, 0);
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, 1_780_000_000L, 1_000, 7, "ap-1", "harbour");
        command(replica, 99, AccountingStateMachine.STATUS_ACCOUNTING_ON, 0, 1_780_000_100L, 100_000, 7, "", "harbour");
        Batch batch = builder.take(1);
        SessionSnapshot s = session(batch, 1);
        assertThat(s.state()).as("closed in this batch").isNotEqualTo(SessionSnapshot.State.ACTIVE);
        assertThat(s.virtualServer())
                .as("the Start in the same batch knew it: never erased to unknown, which sinks write as NULL")
                .isEqualTo("harbour");
        assertThat(s.acctSessionId()).isNotNull();
        assertThat(s.nasDevice()).isEqualTo("ap-1");
        assertThat(s.rawAttributes()).isNotNull();
        assertThat(s.startedAt()).isNotNull();
    }

    @Test
    void lostStopEndsTheSessionAtItsLastEventNotAtTheSweep() {
        BatchBuilder builder = new BatchBuilder("pg", false);
        StateMachineReplica replica = replica(builder, 0);
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, 1_780_000_000L, 1_780_000_000_000L);
        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 300, 1_780_000_300L, 1_780_000_300_000L);
        builder.take(1);
        // the Stop never arrives; the default idle timeout (2 h) removes the session at the next sweep
        long sweep = 1_780_000_300_000L + 7_200_000L + 42_000L;
        assertThat(replica.machine().sweep(sweep)).isEqualTo(1);
        SessionSnapshot s = session(builder.take(1), 1);
        assertThat(s.closeCause()).isEqualTo(SessionSnapshot.CloseCause.IDLE_TIMEOUT);
        assertThat(s.stoppedAt()).as("the last event, not the sweep").isEqualTo(1_780_000_300_000L);
        assertThat(s.lastReceivedAt()).isEqualTo(1_780_000_300_000L);
        assertThat(s.sessionTime()).isEqualTo(300);
    }

    /** State version 13 (ADR 0082): a session an operator closed is exported as such, ending at its last event. */
    @Test
    void aSessionClosedByAnOperatorIsExportedAsSuchAndEndsAtItsLastEvent() {
        BatchBuilder builder = new BatchBuilder("pg", true);
        StateMachineReplica replica = replica(builder, 0);
        for (int m = 0; m < 3; m++) {
            replica.machine().reportMemberVersion(m, AccountingStateMachine.STATE_VERSION, 3, false);
        }
        long t = 1_780_000_000_000L;
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, t);
        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 300, t + 300_000);
        builder.take(1);
        io.radiusward.protocol.SessionCloseEncoder close = new io.radiusward.protocol.SessionCloseEncoder()
                .wrapAndApplyHeader(buffer, 0, new MessageHeaderEncoder())
                .correlationId(5)
                .sessionKeyHi(1)
                .sessionKeyLo(1);
        replica.onSessionMessage(
                1_000_000, t + 900_000, buffer, 0, MessageHeaderEncoder.ENCODED_LENGTH + close.encodedLength());
        SessionSnapshot s = session(builder.take(1), 1);
        assertThat(s.closeCause()).isEqualTo(SessionSnapshot.CloseCause.OPERATOR);
        assertThat(s.state()).isEqualTo(SessionSnapshot.State.STOPPED);
        assertThat(s.stoppedAt())
                .as("its last event, not when the operator closed it")
                .isEqualTo(t + 300_000);
        assertThat(io.radiusward.export.ExportJson.session(
                        s,
                        new io.radiusward.export.Attributes(
                                io.radiusward.radius.dictionary.DictionaryLoader.loadBundled())))
                .contains("\"close_cause\":\"operator\"");
    }

    /**
     * State version 12: an Interim without progress is a duplicate, so nothing is exported for it, but the session
     * was seen. When it later idles out it ends at that Interim, not at its last change.
     */
    @Test
    void anInterimWithoutProgressExportsNothingAndIsWhereAnIdleSessionEnds() {
        BatchBuilder builder = new BatchBuilder("pg", true);
        StateMachineReplica replica = replica(builder, 0);
        for (int m = 0; m < 3; m++) {
            replica.machine().reportMemberVersion(m, AccountingStateMachine.STATE_VERSION, 3, false);
        }
        assertThat(replica.machine().atLeast(12)).isTrue();
        long t = 1_780_000_000_000L;
        command(replica, 1, AccountingStateMachine.STATUS_START, 0, t);
        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 300, t + 300_000);
        builder.take(1);

        long again = t + 3_600_000; // an hour later, the same counters
        command(replica, 1, AccountingStateMachine.STATUS_INTERIM, 300, again);
        Batch duplicate = builder.take(1);
        assertThat(duplicate.events()).as("a duplicate: no event").isEmpty();
        assertThat(duplicate.sessions()).as("and no session row").isEmpty();

        assertThat(replica.machine().sweep(t + 300_000 + 7_200_000 + 1_000))
                .as("two hours after its last change, one after it was last reported")
                .isZero();
        assertThat(replica.machine().sweep(again + 7_200_000 + 1_000)).isEqualTo(1);
        SessionSnapshot s = session(builder.take(1), 1);
        assertThat(s.closeCause()).isEqualTo(SessionSnapshot.CloseCause.IDLE_TIMEOUT);
        assertThat(s.stoppedAt()).as("its last Interim").isEqualTo(again);
        assertThat(s.sessionTime()).as("its progress as last applied").isEqualTo(300);
    }
}

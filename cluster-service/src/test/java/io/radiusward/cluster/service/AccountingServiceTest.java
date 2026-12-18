/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.cluster.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.aeron.Publication;
import io.aeron.cluster.service.ClientSession;
import io.aeron.cluster.service.Cluster;
import io.aeron.logbuffer.Header;
import io.aeron.protocol.DataHeaderFlyweight;
import io.radiusward.protocol.AccountingCommandEncoder;
import io.radiusward.protocol.AccountingCommittedDecoder;
import io.radiusward.protocol.AccountingRejectedDecoder;
import io.radiusward.protocol.MessageHeaderDecoder;
import io.radiusward.protocol.MessageHeaderEncoder;
import io.radiusward.protocol.Outcome;
import io.radiusward.protocol.RejectReason;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.List;
import org.agrona.DirectBuffer;
import org.agrona.concurrent.NoOpIdleStrategy;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/**
 * The service between Aeron Cluster and the state machine: what it answers for each log entry, when it stays silent,
 * and that an answer it cannot deliver never changes what was applied.
 */
class AccountingServiceTest {

    private static final long SWEEP_MS = 60_000;

    private final UnsafeBuffer buffer = new UnsafeBuffer(new byte[1024]);
    private final MessageHeaderEncoder headerEncoder = new MessageHeaderEncoder();
    private final List<long[]> timers = new ArrayList<>(); // {correlationId, deadline}
    private final List<byte[]> egress = new ArrayList<>();
    /** What the session's offer returns; positive: delivered. */
    private long offerResult = 1;

    private int offers;
    private long logPosition;

    private final Cluster cluster = (Cluster) Proxy.newProxyInstance(
            getClass().getClassLoader(),
            new Class<?>[] {Cluster.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "idleStrategy" -> NoOpIdleStrategy.INSTANCE;
                case "memberId" -> 0;
                case "role" -> Cluster.Role.LEADER;
                case "logPosition" -> logPosition;
                case "scheduleTimer" -> {
                    timers.add(new long[] {(long) args[0], (long) args[1]});
                    yield true;
                }
                default -> throw new UnsupportedOperationException(method.getName());
            });

    private final ClientSession session = (ClientSession) Proxy.newProxyInstance(
            getClass().getClassLoader(),
            new Class<?>[] {ClientSession.class},
            (proxy, method, args) -> switch (method.getName()) {
                case "id" -> 7L;
                case "offer" -> {
                    offers++;
                    if (offerResult > 0) {
                        byte[] copy = new byte[(int) args[2]];
                        ((DirectBuffer) args[0]).getBytes((int) args[1], copy);
                        egress.add(copy);
                    }
                    yield offerResult;
                }
                default -> throw new UnsupportedOperationException(method.getName());
            });

    private AccountingService service(AccountingStateMachine.Settings settings) {
        AccountingService service = new AccountingService(settings, SWEEP_MS);
        service.onStart(cluster, null);
        return service;
    }

    /** The header of the log entry that ends at {@code position}. */
    private static Header headerAt(long position) {
        UnsafeBuffer frame = new UnsafeBuffer(new byte[64]);
        frame.putInt(DataHeaderFlyweight.FRAME_LENGTH_FIELD_OFFSET, 32, java.nio.ByteOrder.LITTLE_ENDIAN);
        frame.putInt(
                DataHeaderFlyweight.TERM_OFFSET_FIELD_OFFSET, (int) position - 32, java.nio.ByteOrder.LITTLE_ENDIAN);
        frame.putInt(DataHeaderFlyweight.TERM_ID_FIELD_OFFSET, 0, java.nio.ByteOrder.LITTLE_ENDIAN);
        Header header = new Header(0, 20);
        header.buffer(frame);
        header.offset(0);
        return header;
    }

    private void start(AccountingService service, ClientSession from, long sessionKey, long position, long now) {
        AccountingCommandEncoder e = new AccountingCommandEncoder()
                .wrapAndApplyHeader(buffer, 0, headerEncoder)
                .correlationId(sessionKey * 10)
                .nasId(1)
                .sessionKeyHi(sessionKey)
                .sessionKeyLo(sessionKey)
                .exactKeyHi(sessionKey)
                .exactKeyLo(sessionKey)
                .statusType(AccountingStateMachine.STATUS_START);
        logPosition = position;
        service.onSessionMessage(
                from, now, buffer, 0, MessageHeaderEncoder.ENCODED_LENGTH + e.encodedLength(), headerAt(position));
    }

    private int templateOf(byte[] message) {
        return new MessageHeaderDecoder().wrap(new UnsafeBuffer(message), 0).templateId();
    }

    private AccountingCommittedDecoder committed(byte[] message) {
        assertThat(templateOf(message)).isEqualTo(AccountingCommittedDecoder.TEMPLATE_ID);
        return new AccountingCommittedDecoder()
                .wrapAndApplyHeader(new UnsafeBuffer(message), 0, new MessageHeaderDecoder());
    }

    @Test
    void anAppliedEventIsAnsweredWithItsLogPositionAndADuplicateAsOne() {
        AccountingService service = service(AccountingStateMachine.Settings.defaults(100));
        start(service, session, 1, 1024, 5_000);
        AccountingCommittedDecoder first = committed(egress.get(0));
        assertThat(first.correlationId()).isEqualTo(10);
        assertThat(first.outcome()).isEqualTo(Outcome.APPLIED);
        assertThat(first.eventId()).as("the entry's position in the log").isEqualTo(1024);
        assertThat(timers).as("the first entry starts the sweep timer").hasSize(1);
        assertThat(timers.get(0)[1]).isEqualTo(5_000 + SWEEP_MS);

        start(service, session, 1, 2048, 5_100);
        assertThat(committed(egress.get(1)).outcome()).isEqualTo(Outcome.DUPLICATE);
        assertThat(timers).as("one timer, not one per entry").hasSize(1);
        assertThat(service.stats().applied()).isEqualTo(1);
        assertThat(service.stats().lastPosition()).isEqualTo(2048);
    }

    @Test
    void aFullSessionStoreIsARejectionForCapacityNotAnAnswer() {
        AccountingService service = service(AccountingStateMachine.Settings.defaults(1));
        start(service, session, 1, 1024, 5_000);
        start(service, session, 2, 2048, 5_001);
        byte[] rejected = egress.get(1);
        assertThat(templateOf(rejected)).isEqualTo(AccountingRejectedDecoder.TEMPLATE_ID);
        AccountingRejectedDecoder r = new AccountingRejectedDecoder()
                .wrapAndApplyHeader(new UnsafeBuffer(rejected), 0, new MessageHeaderDecoder());
        assertThat(r.correlationId()).isEqualTo(20);
        assertThat(r.reason()).isEqualTo(RejectReason.CAPACITY);
        assertThat(service.stats().applied()).isEqualTo(1);
    }

    /** Replayed entries have no session: applied all the same, nothing sent. */
    @Test
    void anEntryReplayedWithoutItsSessionIsAppliedAndNotAnswered() {
        AccountingService service = service(AccountingStateMachine.Settings.defaults(100));
        start(service, null, 1, 1024, 5_000);
        assertThat(egress).isEmpty();
        assertThat(offers).isZero();
        assertThat(service.stats().applied()).isEqualTo(1);
    }

    /**
     * A reply the session cannot take is tried three times and then dropped and counted. The entry stays applied: the
     * NAS retransmits and is answered as a duplicate.
     */
    @Test
    void aReplyUnderBackPressureIsDroppedAfterThreeAttemptsAndTheStateStands() {
        AccountingService service = service(AccountingStateMachine.Settings.defaults(100));
        offerResult = Publication.BACK_PRESSURED;
        start(service, session, 1, 1024, 5_000);
        assertThat(offers).isEqualTo(3);
        assertThat(service.stats().egressDropped()).isEqualTo(1);
        assertThat(service.stats().applied()).isEqualTo(1);

        offerResult = 1;
        start(service, session, 1, 2048, 5_100); // the retransmission
        assertThat(committed(egress.get(0)).outcome()).isEqualTo(Outcome.DUPLICATE);
        assertThat(service.stats().egressDropped()).isEqualTo(1);
    }

    @Test
    void aSessionThatIsGoneIsNotRetriedOrCounted() {
        AccountingService service = service(AccountingStateMachine.Settings.defaults(100));
        offerResult = Publication.NOT_CONNECTED;
        start(service, session, 1, 1024, 5_000);
        offerResult = Publication.CLOSED;
        start(service, session, 2, 2048, 5_001);
        assertThat(offers).as("once each").isEqualTo(2);
        assertThat(service.stats().egressDropped()).isZero();
        assertThat(service.stats().applied()).isEqualTo(2);
    }

    @Test
    void anEntryOfAnotherSchemaIsIgnored() {
        AccountingService service = service(AccountingStateMachine.Settings.defaults(100));
        buffer.setMemory(0, 64, (byte) 0);
        buffer.putShort(
                4, (short) 4242, java.nio.ByteOrder.LITTLE_ENDIAN); // schema id, after block length and template id
        service.onSessionMessage(session, 1, buffer, 0, 64, headerAt(1024));
        assertThat(egress).isEmpty();
        assertThat(timers).isEmpty();
        assertThat(service.stats().applied()).isZero();
    }

    /**
     * The log says every member supports a version this member's code does not know (it runs an older release than
     * its own earlier report): applying on with older rules would diverge, so the service stops and says why.
     */
    @Test
    void aMemberThatCannotApplyTheActiveVersionStopsItsService() {
        int known = StateVersions.BASELINE + 1;
        AccountingService service =
                service(AccountingStateMachine.Settings.defaults(100).withSupportedVersion(known));
        for (int member = 0; member < 3; member++) {
            int reported = member;
            org.assertj.core.api.ThrowableAssert.ThrowingCallable report = () -> {
                io.radiusward.protocol.MemberLogPositionEncoder e =
                        new io.radiusward.protocol.MemberLogPositionEncoder()
                                .wrapAndApplyHeader(buffer, 0, headerEncoder)
                                .memberId(reported)
                                .logPosition(1)
                                .supportedVersion(known + 1)
                                .clusterSize(3)
                                .hold((short) 0);
                service.onSessionMessage(
                        null, 1, buffer, 0, MessageHeaderEncoder.ENCODED_LENGTH + e.encodedLength(), headerAt(1024));
            };
            if (member < 2) {
                org.assertj.core.api.Assertions.assertThatCode(report).doesNotThrowAnyException();
            } else {
                assertThatThrownBy(report)
                        .isInstanceOf(org.agrona.concurrent.AgentTerminationException.class)
                        .hasMessageContaining("supports up to " + known);
            }
        }
        assertThat(service.stats().fatal()).contains("state version " + (known + 1));
    }

    @Test
    void theSweepTimerRunsTheSweepAndIsSetAgainOneIntervalOn() {
        AccountingService service = service(AccountingStateMachine.Settings.defaults(100));
        start(service, session, 1, 1024, 5_000);
        timers.clear();
        long idle = 5_000 + 7_200_000 + 1_000; // past the default idle timeout
        logPosition = 4096;
        service.onTimerEvent(LogApplier.SWEEP_TIMER_ID, idle);
        assertThat(timers).hasSize(1);
        assertThat(timers.get(0)[1]).isEqualTo(idle + SWEEP_MS);
        assertThat(service.stats().activeSessions())
                .as("the idle session was closed")
                .isZero();

        timers.clear();
        service.onTimerEvent(12345, idle + 1); // not the sweep's timer
        assertThat(timers).isEmpty();
    }
}

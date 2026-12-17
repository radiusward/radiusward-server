/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.aeron.cluster.client.AeronCluster;
import io.radiusward.protocol.AccountingCommittedEncoder;
import io.radiusward.protocol.AccountingRejectedEncoder;
import io.radiusward.protocol.AuthReservationResultEncoder;
import io.radiusward.protocol.MessageHeaderDecoder;
import io.radiusward.protocol.MessageHeaderEncoder;
import io.radiusward.protocol.Outcome;
import io.radiusward.protocol.RejectReason;
import io.radiusward.protocol.ReservationResult;
import io.radiusward.protocol.SessionReportEncoder;
import io.radiusward.protocol.SessionStatus;
import io.radiusward.protocol.SqnOutcome;
import io.radiusward.protocol.SqnResultEncoder;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import org.agrona.BufferUtil;
import org.agrona.concurrent.UnsafeBuffer;
import org.agrona.concurrent.ringbuffer.OneToOneRingBuffer;
import org.agrona.concurrent.ringbuffer.RingBuffer;
import org.agrona.concurrent.ringbuffer.RingBufferDescriptor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * Where the cluster client agent puts what the cluster sends back, called as the cluster's egress does, without a
 * cluster: accounting outcomes and leader changes to the accounting agent, reservation and SQN results to the waiting
 * worker, reports to the waiting CoA query, and nothing for messages of another schema.
 */
class ClusterClientAgentTest {

    private final RingBuffer toCluster = ring(4096);
    private final RingBuffer fromCluster = ring(4096);
    private final ServerStats stats = new ServerStats();
    private final ClusterReservations reservations =
            new ClusterReservations(2, 7, Duration.ofSeconds(5), Duration.ofSeconds(45));
    private final ClusterClientAgent agent =
            new ClusterClientAgent(new AeronCluster.Context(), toCluster, fromCluster, stats, reservations);
    private final UnsafeBuffer message = new UnsafeBuffer(new byte[256]);

    @AfterEach
    void close() {
        agent.onClose();
    }

    private static RingBuffer ring(int capacity) {
        return new OneToOneRingBuffer(
                new UnsafeBuffer(BufferUtil.allocateDirectAligned(capacity + RingBufferDescriptor.TRAILER_LENGTH, 64)));
    }

    private void egress(int length) {
        agent.onMessage(1, 0, message, 0, length, null);
    }

    /** The message types and correlation ids that reached the accounting agent. */
    private List<long[]> toAccounting() {
        List<long[]> seen = new ArrayList<>();
        fromCluster.read((type, buffer, index, length) -> seen.add(
                new long[] {type, length > 1 ? buffer.getLong(index + MessageHeaderEncoder.ENCODED_LENGTH) : 0}));
        return seen;
    }

    @Test
    void accountingOutcomesGoToTheAccountingAgent() {
        AccountingCommittedEncoder committed = new AccountingCommittedEncoder()
                .wrapAndApplyHeader(message, 0, new MessageHeaderEncoder())
                .correlationId(41)
                .outcome(Outcome.APPLIED)
                .eventId(3);
        egress(MessageHeaderEncoder.ENCODED_LENGTH + committed.encodedLength());
        AccountingRejectedEncoder rejected = new AccountingRejectedEncoder()
                .wrapAndApplyHeader(message, 0, new MessageHeaderEncoder())
                .correlationId(42)
                .reason(RejectReason.CAPACITY);
        egress(MessageHeaderEncoder.ENCODED_LENGTH + rejected.encodedLength());

        assertThat(toAccounting())
                .extracting(m -> m[0], m -> m[1])
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple((long) UdpAgent.COMMITTED_MSG, 41L),
                        org.assertj.core.groups.Tuple.tuple((long) UdpAgent.REJECTED_MSG, 42L));
    }

    @Test
    void aNewLeaderIsSignalledSoPendingRequestsAreSubmittedAgain() {
        agent.onNewLeader(1, 2, 3, "");
        assertThat(toAccounting()).extracting(m -> m[0]).containsExactly((long) UdpAgent.NEW_LEADER_MSG);
    }

    /** TACACS+ accounting results and leader changes (ADR 0070) go to the TACACS+ agent, not the accounting agent. */
    @Test
    void tacacsResultsAndNewLeadersReachTheTacacsAgent() {
        TacacsClusterLink tacacs = new TacacsClusterLink();
        agent.tacacs(tacacs);
        io.radiusward.protocol.TacacsAccountingResultEncoder result =
                new io.radiusward.protocol.TacacsAccountingResultEncoder()
                        .wrapAndApplyHeader(message, 0, new MessageHeaderEncoder())
                        .correlationId(Long.MIN_VALUE | 77)
                        .outcome(io.radiusward.protocol.TacacsAccountingOutcome.DUPLICATE)
                        .eventId(9);
        egress(MessageHeaderEncoder.ENCODED_LENGTH + result.encodedLength());
        agent.onNewLeader(1, 2, 3, "");

        List<long[]> seen = new ArrayList<>();
        tacacs.fromCluster.read((type, buffer, index, length) -> seen.add(
                new long[] {type, length > 1 ? buffer.getLong(index + MessageHeaderEncoder.ENCODED_LENGTH) : 0}));
        assertThat(seen)
                .extracting(m -> m[0], m -> m[1])
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple((long) TacacsClusterLink.RESULT_MSG, Long.MIN_VALUE | 77),
                        org.assertj.core.groups.Tuple.tuple((long) TacacsClusterLink.NEW_LEADER_MSG, 0L));
        assertThat(toAccounting())
                .as("the RADIUS accounting agent hears of the leader, not of the result")
                .extracting(m -> m[0])
                .containsExactly((long) UdpAgent.NEW_LEADER_MSG);
    }

    @Test
    void aFullRingIsCountedAndNothingElseHappens() {
        while (fromCluster.write(UdpAgent.NEW_LEADER_MSG, message, 0, 1)) {
            // fill it
        }
        agent.onNewLeader(1, 2, 3, "");
        AccountingCommittedEncoder committed = new AccountingCommittedEncoder()
                .wrapAndApplyHeader(message, 0, new MessageHeaderEncoder())
                .correlationId(41)
                .outcome(Outcome.APPLIED);
        egress(MessageHeaderEncoder.ENCODED_LENGTH + committed.encodedLength());
        assertThat(stats.get(ServerStats.Counter.RING_FULL)).isEqualTo(2);
    }

    @Test
    void messagesOfAnotherSchemaAreIgnored() {
        new AccountingCommittedEncoder()
                .wrapAndApplyHeader(message, 0, new MessageHeaderEncoder())
                .correlationId(41);
        message.putShort(4, (short) (MessageHeaderDecoder.SCHEMA_ID + 1)); // the header's schema id
        egress(64);
        assertThat(toAccounting()).isEmpty();
    }

    @Test
    void aReservationResultReachesTheWorkerThatAsked() throws Exception {
        SessionLimits worker = reservations.forWorker(1);
        CompletableFuture<Integer> outcome = CompletableFuture.supplyAsync(() -> worker.reserve(11, 22, 3));
        long id = nextRequest();
        AuthReservationResultEncoder result = new AuthReservationResultEncoder()
                .wrapAndApplyHeader(message, 0, new MessageHeaderEncoder())
                .correlationId(id)
                .result(ReservationResult.DENIED);
        egress(MessageHeaderEncoder.ENCODED_LENGTH + result.encodedLength());
        assertThat(outcome.get()).isEqualTo(SessionLimits.DENIED);
    }

    @Test
    void anSqnResultReachesTheWorkerThatAsked() throws Exception {
        SessionLimits worker = reservations.forWorker(0);
        CompletableFuture<Long> sqn = CompletableFuture.supplyAsync(() -> worker.nextSqn(5, 0));
        long id = nextRequest();
        SqnResultEncoder result = new SqnResultEncoder()
                .wrapAndApplyHeader(message, 0, new MessageHeaderEncoder())
                .correlationId(id)
                .outcome(SqnOutcome.OK)
                .sqn(0x1234);
        egress(MessageHeaderEncoder.ENCODED_LENGTH + result.encodedLength());
        assertThat(sqn.get()).isEqualTo(0x1234);
    }

    @Test
    void aReportReachesTheWaitingQuery() throws Exception {
        ClusterQueries queries = new ClusterQueries();
        agent.queries(queries);
        CompletableFuture<ClusterQueries.Session> session = CompletableFuture.supplyAsync(() -> {
            try {
                return queries.session(8, 9, Duration.ofSeconds(5));
            } catch (java.util.concurrent.TimeoutException e) {
                throw new IllegalStateException(e);
            }
        });
        long[] id = new long[1];
        io.radiusward.testing.Await.until(
                Duration.ofSeconds(5),
                "the query",
                () -> queries.requests()
                                .read((type, buffer, index, length) ->
                                        id[0] = buffer.getLong(index + MessageHeaderEncoder.ENCODED_LENGTH))
                        > 0);
        SessionReportEncoder report = new SessionReportEncoder()
                .wrapAndApplyHeader(message, 0, new MessageHeaderEncoder())
                .correlationId(id[0])
                .status(SessionStatus.ACTIVE)
                .nasId(4)
                .putIdentity(new byte[0], 0, 0);
        egress(MessageHeaderEncoder.ENCODED_LENGTH + report.encodedLength());
        assertThat(session.get().nasId()).isEqualTo(4);
        assertThat(session.get().active()).isTrue();
        assertThat(toAccounting()).as("not an accounting message").isEmpty();
    }

    /** Waits for the next request a worker writes for the cluster; its correlation id, the first field. */
    private long nextRequest() {
        long[] id = new long[1];
        io.radiusward.testing.Await.until(
                Duration.ofSeconds(5),
                "the worker's request",
                () -> reservations
                                .requests()
                                .read((type, buffer, index, length) ->
                                        id[0] = buffer.getLong(index + MessageHeaderEncoder.ENCODED_LENGTH))
                        > 0);
        return id[0];
    }

    /**
     * While it waits for a cluster that does not answer, the agent reports work only when its connect advances, so the
     * thread it shares with the UDP and authentication agents backs off instead of spinning a core (it did, for the
     * 5 s each attempt takes to time out).
     */
    @Test
    void waitingForAClusterThatDoesNotAnswerIsIdle() {
        java.nio.file.Path aeronDir = java.nio.file.Path.of(
                System.getProperty("java.io.tmpdir"),
                "cluster-client-idle-" + ProcessHandle.current().pid());
        try (io.aeron.driver.MediaDriver driver =
                io.aeron.driver.MediaDriver.launch(new io.aeron.driver.MediaDriver.Context()
                        .aeronDirectoryName(aeronDir.toString())
                        .threadingMode(io.aeron.driver.ThreadingMode.SHARED)
                        .dirDeleteOnStart(true)
                        .dirDeleteOnShutdown(true))) {
            int nothing = io.radiusward.testing.Ports.freePort(); // no cluster member listens there
            ClusterClientAgent waiting = new ClusterClientAgent(
                    new AeronCluster.Context()
                            .aeronDirectoryName(driver.aeronDirectoryName())
                            .ingressChannel("aeron:udp")
                            .ingressEndpoints("0=localhost:" + nothing)
                            .egressChannel("aeron:udp?endpoint=localhost:0")
                            .messageTimeoutNs(Duration.ofSeconds(5).toNanos()),
                    ring(4096),
                    ring(4096),
                    new ServerStats());
            try {
                long passes = 0;
                long work = 0;
                long until = System.nanoTime() + Duration.ofSeconds(1).toNanos();
                while (System.nanoTime() - until < 0) {
                    work += waiting.doWork();
                    passes++;
                }
                assertThat(passes).as("passes made").isGreaterThan(1_000);
                assertThat(work)
                        .as("work reported in %d passes while the connect waits", passes)
                        .isLessThan(20);
            } finally {
                waiting.onClose();
            }
        }
    }
}

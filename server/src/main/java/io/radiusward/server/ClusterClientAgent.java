/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static io.radiusward.server.ServerStats.Counter;

import io.aeron.cluster.client.AeronCluster;
import io.aeron.cluster.client.EgressListener;
import io.aeron.logbuffer.BufferClaim;
import io.aeron.logbuffer.Header;
import io.radiusward.protocol.AccountingCommittedDecoder;
import io.radiusward.protocol.AccountingRejectedDecoder;
import io.radiusward.protocol.MessageHeaderDecoder;
import org.agrona.CloseHelper;
import org.agrona.DirectBuffer;
import org.agrona.concurrent.Agent;
import org.agrona.concurrent.ControlledMessageHandler;
import org.agrona.concurrent.ringbuffer.RingBuffer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Owns the Aeron Cluster client (ADR 0011). Moves commands from the to-cluster ring buffer into the cluster
 * with {@code tryClaim} (no extra copy) and keeps polling egress even while the cluster backpressures or
 * elects a leader. Commit/reject notifications go back to the UDP agent through the from-cluster ring.
 *
 * <p>Connects asynchronously and reconnects after a lost session. Commands offered to a leader that died
 * before committing are not resent: the pending request times out and the NAS retransmission is submitted
 * again, which the cluster's dedup makes safe.
 *
 * <p>Every command it sends is answered. When commands wait longer than the answer timeout without a word from the
 * cluster — no reply, no new leader — the session is dropped and connected again: the cluster closed it without
 * telling, as a leader restarted as the same member does, and Aeron's client would notice only after about 30 s.
 */
final class ClusterClientAgent implements Agent, EgressListener {

    private static final Logger LOG = LogManager.getLogger(ClusterClientAgent.class);

    private static final long KEEP_ALIVE_INTERVAL_NS = 1_000_000_000L;
    private static final long RECONNECT_BACKOFF_NS = 500_000_000L;

    private final AeronCluster.Context template;
    private final RingBuffer toCluster;
    private final RingBuffer fromCluster;
    private final ServerStats stats;
    private final ClusterReservations reservations;
    private ClusterQueries queries;
    private TacacsClusterLink tacacs;
    private final io.radiusward.protocol.SqnResultDecoder sqnResult = new io.radiusward.protocol.SqnResultDecoder();
    private final io.radiusward.protocol.AuthReservationResultDecoder reservationResult =
            new io.radiusward.protocol.AuthReservationResultDecoder();
    private final BufferClaim claim = new BufferClaim();
    private final MessageHeaderDecoder headerDecoder = new MessageHeaderDecoder();
    private final ControlledMessageHandler commandHandler = this::onCommand;
    private final org.agrona.concurrent.UnsafeBuffer signal = new org.agrona.concurrent.UnsafeBuffer(new byte[1]);

    private AeronCluster cluster;
    private AeronCluster.AsyncConnect connecting;
    private long lastSendNs;
    private long nextConnectNs;
    private long now;
    /** When the oldest command not followed by a word from the cluster was offered; 0 when none waits. */
    private long unansweredSinceNs;

    private final long answerTimeoutNs;

    /** {@code server.cluster.answer.timeout}'s default: above a failover, a heartbeat timeout and an election. */
    static final java.time.Duration ANSWER_TIMEOUT = java.time.Duration.ofSeconds(5);

    ClusterClientAgent(AeronCluster.Context template, RingBuffer toCluster, RingBuffer fromCluster, ServerStats stats) {
        this(template, toCluster, fromCluster, stats, null);
    }

    /** @param reservations simultaneous-use requests of the access workers, or {@code null} without authentication */
    ClusterClientAgent(
            AeronCluster.Context template,
            RingBuffer toCluster,
            RingBuffer fromCluster,
            ServerStats stats,
            ClusterReservations reservations) {
        this(template, toCluster, fromCluster, stats, reservations, ANSWER_TIMEOUT);
    }

    /** @param answerTimeout how long commands may wait without a word from the cluster before it connects again */
    ClusterClientAgent(
            AeronCluster.Context template,
            RingBuffer toCluster,
            RingBuffer fromCluster,
            ServerStats stats,
            ClusterReservations reservations,
            java.time.Duration answerTimeout) {
        this.answerTimeoutNs = answerTimeout.toNanos();
        this.template = template.egressListener(this);
        this.toCluster = toCluster;
        this.fromCluster = fromCluster;
        this.stats = stats;
        this.reservations = reservations;
    }

    @Override
    public int doWork() {
        now = System.nanoTime();
        if (cluster == null) {
            return connect();
        }
        if (unansweredSinceNs != 0 && now - unansweredSinceNs > answerTimeoutNs) {
            LOG.warn(
                    "no answer from the cluster for {} ms while commands wait; connecting again",
                    (now - unansweredSinceNs) / 1_000_000);
            stats.increment(Counter.CLUSTER_UNANSWERED);
            CloseHelper.quietClose(cluster); // the next duty cycle finds it closed and connects again
        }
        if (cluster.isClosed()) {
            LOG.warn("cluster session lost; reconnecting");
            unansweredSinceNs = 0;
            stats.increment(Counter.CLUSTER_DISCONNECTS);
            stats.connected(false);
            CloseHelper.quietClose(cluster);
            cluster = null;
            nextConnectNs = now + RECONNECT_BACKOFF_NS;
            return 1;
        }
        int work = cluster.pollEgress();
        work += toCluster.controlledRead(commandHandler, 64);
        if (reservations != null) {
            work += reservations.requests().controlledRead(commandHandler, 16);
        }
        if (queries != null) {
            work += queries.requests().controlledRead(commandHandler, 8);
        }
        if (tacacs != null) {
            work += tacacs.toCluster.controlledRead(commandHandler, 16);
        }
        if (now - lastSendNs > KEEP_ALIVE_INTERVAL_NS && cluster.sendKeepAlive()) {
            lastSendNs = now;
        }
        return work;
    }

    private int connect() {
        if (now - nextConnectNs < 0) {
            return 0;
        }
        try {
            boolean started = connecting == null;
            if (started) {
                connecting = AeronCluster.asyncConnect(template.clone());
            }
            int step = connecting.step();
            AeronCluster connected = connecting.poll();
            if (connected != null) {
                connecting = null;
                cluster = connected;
                lastSendNs = now;
                stats.increment(Counter.CLUSTER_CONNECTS);
                stats.connected(true);
                notifyNewLeader(); // after a lost session, commands offered to the old one may be gone
                LOG.info(
                        "connected to cluster, session {}, leader {}",
                        connected.clusterSessionId(),
                        connected.leaderMemberId());
                return 1;
            }
            // work only when the connect moved on: waiting for an answer lets the shared thread back off, as an
            // attempt at a cluster that does not answer takes the message timeout (5 s) to fail
            return started || connecting.step() != step ? 1 : 0;
        } catch (RuntimeException e) {
            LOG.warn("cluster connect failed: {}", e.getMessage());
            CloseHelper.quietClose(connecting);
            connecting = null;
            nextConnectNs = now + RECONNECT_BACKOFF_NS;
            return 0;
        }
    }

    private ControlledMessageHandler.Action onCommand(int msgTypeId, DirectBuffer buffer, int index, int length) {
        long result = cluster.tryClaim(length, claim);
        if (result > 0) {
            claim.buffer().putBytes(claim.offset() + AeronCluster.SESSION_HEADER_LENGTH, buffer, index, length);
            claim.commit();
            lastSendNs = now;
            if (unansweredSinceNs == 0) {
                unansweredSinceNs = now;
            }
            stats.increment(Counter.OFFERED);
            return ControlledMessageHandler.Action.COMMIT;
        }
        stats.increment(Counter.BACK_PRESSURED);
        return ControlledMessageHandler.Action.ABORT; // keep it in the ring and try again next duty cycle
    }

    @Override
    public void onMessage(
            long clusterSessionId, long timestamp, DirectBuffer buffer, int offset, int length, Header header) {
        unansweredSinceNs = 0; // a word from the cluster: the session lives
        headerDecoder.wrap(buffer, offset);
        if (headerDecoder.schemaId() != MessageHeaderDecoder.SCHEMA_ID) {
            return;
        }
        if (headerDecoder.templateId() == io.radiusward.protocol.AuthReservationResultDecoder.TEMPLATE_ID) {
            if (reservations != null) {
                reservationResult.wrapAndApplyHeader(buffer, offset, headerDecoder);
                reservations.deliver(
                        reservationResult.correlationId(),
                        reservationResult.result().value());
            }
            return;
        }
        if (headerDecoder.templateId() == io.radiusward.protocol.TacacsAccountingResultDecoder.TEMPLATE_ID) {
            if (tacacs != null && !tacacs.fromCluster.write(TacacsClusterLink.RESULT_MSG, buffer, offset, length)) {
                stats.incrementShared(Counter.RING_FULL); // the device's record times out and is sent again
            }
            return;
        }
        if (headerDecoder.templateId() == io.radiusward.protocol.SqnResultDecoder.TEMPLATE_ID) {
            if (reservations != null) {
                sqnResult.wrapAndApplyHeader(buffer, offset, headerDecoder);
                reservations.deliverSqn(
                        sqnResult.correlationId(), sqnResult.outcome().value(), sqnResult.sqn());
            }
            return;
        }
        switch (headerDecoder.templateId()) {
            case io.radiusward.protocol.SessionReportDecoder.TEMPLATE_ID,
                    io.radiusward.protocol.UserSessionsReportDecoder.TEMPLATE_ID,
                    io.radiusward.protocol.SessionPageReportDecoder.TEMPLATE_ID,
                    io.radiusward.protocol.SinkReportDecoder.TEMPLATE_ID,
                    io.radiusward.protocol.SessionCloseResultDecoder.TEMPLATE_ID -> {
                if (queries != null) {
                    queries.deliver(buffer, offset, length);
                }
                return;
            }
            default -> {}
        }
        int msgType = switch (headerDecoder.templateId()) {
            case AccountingCommittedDecoder.TEMPLATE_ID -> UdpAgent.COMMITTED_MSG;
            case AccountingRejectedDecoder.TEMPLATE_ID -> UdpAgent.REJECTED_MSG;
            default -> 0;
        };
        if (msgType != 0 && !fromCluster.write(msgType, buffer, offset, length)) {
            stats.incrementShared(Counter.RING_FULL); // the NAS retransmit will be answered as a duplicate
        }
    }

    @Override
    public void onNewLeader(long clusterSessionId, long leadershipTermId, int leaderMemberId, String ingressEndpoints) {
        unansweredSinceNs = 0;
        LOG.info("new cluster leader {} (term {}); resubmitting pending requests", leaderMemberId, leadershipTermId);
        notifyNewLeader();
    }

    private void notifyNewLeader() {
        if (!fromCluster.write(UdpAgent.NEW_LEADER_MSG, signal, 0, 1)) {
            stats.incrementShared(Counter.RING_FULL); // NAS retransmits remain the fallback
        }
        if (tacacs != null && !tacacs.fromCluster.write(TacacsClusterLink.NEW_LEADER_MSG, signal, 0, 1)) {
            stats.incrementShared(Counter.RING_FULL); // the device's record times out and is sent again
        }
    }

    /** TACACS+ accounting records (ADR 0070); set before the agent starts. */
    void tacacs(TacacsClusterLink link) {
        this.tacacs = link;
    }

    /** Questions to the replicated state (CoA, ADR 0036); set before the agent starts. */
    void queries(ClusterQueries queries) {
        this.queries = queries;
    }

    boolean connected() {
        return cluster != null && !cluster.isClosed();
    }

    @Override
    public void onClose() {
        stats.connected(false);
        CloseHelper.quietCloseAll(connecting, cluster);
    }

    @Override
    public String roleName() {
        return "cluster-client";
    }
}

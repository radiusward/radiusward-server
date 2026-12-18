/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.protocol.MessageHeaderDecoder;
import io.radiusward.protocol.MessageHeaderEncoder;
import io.radiusward.protocol.TacacsAccountingEncoder;
import io.radiusward.protocol.TacacsAccountingOutcome;
import io.radiusward.protocol.TacacsAccountingResultDecoder;
import io.radiusward.tacacs.codec.AcctRequest;
import io.radiusward.tacacs.codec.Arguments;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsEncoder;
import io.radiusward.tacacs.codec.TacacsPacket;
import io.radiusward.tacacs.codec.TacacsStatus;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import org.agrona.concurrent.MessageHandler;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * The accounting service of the {@link TacacsAgent} (RFC 8907 §7, ADR 0070). Each REQUEST goes to the cluster as a
 * {@code TacacsAccounting} command through the {@link TacacsClusterLink} and is kept in a pending slot until its
 * commit comes back, when the session is answered with SUCCESS: the ACK boundary of RADIUS accounting holds for
 * TACACS+ too. After a new leader the pending commands go again; the cluster recognises one it committed before. A
 * record's key, which deduplicates a retransmission, is a hash of the whole revealed body (the record type, user, port,
 * remote address and arguments) told apart by the device; the session id is left out, since a device sends a record
 * again in a new session. Without a cluster every record is answered with ERROR. On the agent's thread; allocates
 * nothing per record.
 */
final class TacacsAccounting {

    private static final byte[] EXPORT_LAG =
            "accounting paused: a required sink is behind".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NOT_ACTIVE =
            "TACACS+ accounting is not active in the cluster yet".getBytes(StandardCharsets.US_ASCII);

    /** Tells a TACACS+ record key from a RADIUS exact key in the cluster's exact-key window. */
    private static final long RECORD_KEY_TAG = 0x7AC0_5EED_0000_0001L;

    private final TacacsDispatcher agent;
    /** The packet the agent is handling, wrapped by it. */
    private final TacacsPacket header;

    private final TacacsClusterLink cluster; // null: accounting answered with ERROR
    private final TacacsAccountingPending pending; // null without a cluster
    private final int serverId;
    private final AcctRequest acct = new AcctRequest();
    private final MessageHandler clusterMessages = this::onCluster;
    private final MessageHeaderEncoder sbeHeader = new MessageHeaderEncoder();
    private final MessageHeaderDecoder sbeHeaderDecoder = new MessageHeaderDecoder();
    private final TacacsAccountingEncoder record = new TacacsAccountingEncoder();
    private final TacacsAccountingResultDecoder result = new TacacsAccountingResultDecoder();
    private final Murmur3 murmur = new Murmur3();
    private final UnsafeBuffer arguments = new UnsafeBuffer(new byte[TacacsAccountingPending.SLOT_SIZE]);
    private final TacacsEncoder encoder = new TacacsEncoder();
    private final ByteBuffer reply = ByteBuffer.allocate(TacacsAgent.REPLY_CAPACITY);
    private final UnsafeBuffer replyView = new UnsafeBuffer(reply);

    /**
     * @param header the agent's view of the packet it is handling
     * @param cluster to the cluster, which commits the records; {@code null}: accounting answered with ERROR
     * @param pendingCapacity how many records may wait for their commit ({@code tacacs.accounting.pending})
     * @param serverId this RADIUS server's id, in the commands
     * @param deviceIds the devices' NAS entry ids by index, in the commands
     */
    TacacsAccounting(
            TacacsDispatcher agent,
            TacacsPacket header,
            TacacsClusterLink cluster,
            int pendingCapacity,
            int serverId,
            UnsafeBuffer[] virtualServerNames) {
        this.virtualServerNames = virtualServerNames;
        this.agent = agent;
        this.header = header;
        this.cluster = cluster;
        this.pending = cluster == null ? null : new TacacsAccountingPending(pendingCapacity);
        this.serverId = serverId;
    }

    /** Virtual server {@code index}'s name as written to the cluster; empty for default's and an unknown index. */
    private UnsafeBuffer virtualServerName(int index) {
        UnsafeBuffer[] names = virtualServerNames; // once: a reload may replace it with a shorter one meanwhile
        return index > 0 && index < names.length && names[index] != null ? names[index] : NO_NAME;
    }

    private static final UnsafeBuffer NO_NAME = new UnsafeBuffer(new byte[0]);

    /**
     * The names of the virtual servers with TACACS+ listeners, by index, encoded once per change of the virtual
     * servers, so no record allocates its name.
     */
    private volatile UnsafeBuffer[] virtualServerNames; // replaced when a reload adds a virtual server

    /** The virtual servers' names after a reload. */
    void virtualServerNames(UnsafeBuffer[] names) {
        this.virtualServerNames = names;
    }

    /** The commands waiting for their commit; {@code null} without a cluster. */
    TacacsAccountingPending pending() {
        return pending;
    }

    /** The results and new leaders the cluster reported, each acted on; how many. */
    int read() {
        return cluster == null ? 0 : cluster.fromCluster.read(clusterMessages, 64);
    }

    /**
     * An accounting REQUEST, the first packet of its session: its body checked, then the record to the cluster.
     *
     * @throws IOException on a malformed body, which closes the connection
     */
    void account(TacacsConnection c, UnsafeBuffer buffer) throws IOException {
        TacacsStatus body = acct.wrap(buffer, header.bodyOffset(), header.bodyLength());
        if (body != TacacsStatus.OK) {
            c.counters.increment(TacacsAgent.Counter.MALFORMED);
            throw new IOException("TACACS+ body: " + body);
        }
        if (cluster == null) {
            agent.error(c, Tacacs.TYPE_ACCOUNTING); // no cluster on this RADIUS server
            return;
        }
        int s = c.sessions.start(
                header.sessionId(),
                Tacacs.TYPE_ACCOUNTING,
                header.minorVersion(),
                acct.privilegeLevel(),
                false,
                agent.now());
        if (s < 0) {
            c.counters.increment(TacacsAgent.Counter.SESSIONS_REFUSED);
            agent.error(c, Tacacs.TYPE_ACCOUNTING);
            return;
        }
        int slot = pending.allocate();
        if (slot < 0) {
            c.counters.increment(TacacsAgent.Counter.AUTH_BUSY);
            agent.end(c, s);
            agent.error(c, Tacacs.TYPE_ACCOUNTING);
            return;
        }
        int length = encodeRecord(c, s, buffer, slot);
        if (length < 0) {
            c.counters.increment(TacacsAgent.Counter.RECORD_TOO_LONG);
            pending.release(slot);
            agent.end(c, s);
            agent.error(c, Tacacs.TYPE_ACCOUNTING);
            return;
        }
        pending.length[slot] = length;
        if (!cluster.toCluster.write(
                TacacsClusterLink.COMMAND_MSG, pending.commands, TacacsAccountingPending.offset(slot), length)) {
            c.counters.increment(TacacsAgent.Counter.AUTH_BUSY);
            pending.release(slot);
            agent.end(c, s);
            agent.error(c, Tacacs.TYPE_ACCOUNTING);
            return;
        }
        c.sessions.pending(s, slot);
        c.sessions.waitFor(s, TacacsSessions.IN_FLIGHT, header.sequenceNumber(), agent.now());
    }

    /** The command of the record {@link #acct} holds, into a pending slot; its length, or -1 when it does not fit. */
    private int encodeRecord(TacacsConnection c, int s, UnsafeBuffer buffer, int slot) {
        Arguments args = acct.arguments();
        int argumentBytes = 0;
        for (int i = 0; i < args.count(); i++) {
            argumentBytes += 1 + args.length(i);
        }
        UnsafeBuffer virtualServer = virtualServerName(c.virtualServer);
        int fixed = MessageHeaderEncoder.ENCODED_LENGTH
                + TacacsAccountingEncoder.BLOCK_LENGTH
                + 5 * 4; // the length of each var data field
        if (fixed
                        + acct.userLength()
                        + acct.portLength()
                        + acct.remoteAddressLength()
                        + argumentBytes
                        + virtualServer.capacity()
                > TacacsAccountingPending.SLOT_SIZE) {
            return -1;
        }
        int at = 0;
        for (int i = 0; i < args.count(); i++) { // as sent: a length byte, then name=value or name*value
            arguments.putByte(at++, (byte) args.length(i));
            arguments.putBytes(at, buffer, args.offset(i), args.length(i));
            at += args.length(i);
        }
        murmur.hash(buffer, header.bodyOffset(), header.bodyLength());
        int device = agent.nasId(c.device); // as reloaded (S4b)
        record.wrapAndApplyHeader(pending.commands, TacacsAccountingPending.offset(slot), sbeHeader)
                .correlationId(TacacsLink.route(c.index, c.generation, s, c.sessions.generation(s)))
                .serverId(serverId)
                .deviceId(device)
                .recordKeyHi(murmur.hi() ^ RECORD_KEY_TAG)
                .recordKeyLo(murmur.lo() ^ (((long) device << 32) | 0x7ac))
                .flags((short) acct.flags())
                .authenMethod((short) acct.authenticationMethod())
                .privilegeLevel((short) acct.privilegeLevel())
                .authenType((short) acct.authenticationType())
                .authenService((short) acct.authenticationService());
        record.putUser(buffer, acct.userOffset(), acct.userLength());
        record.putPort(buffer, acct.portOffset(), acct.portLength());
        record.putRemoteAddress(buffer, acct.remoteAddressOffset(), acct.remoteAddressLength());
        record.putArguments(arguments, 0, at);
        record.putVirtualServer(virtualServer, 0, virtualServer.capacity()); // ADR 0074: empty for default
        return MessageHeaderEncoder.ENCODED_LENGTH + record.encodedLength();
    }

    /** From the cluster: a record's result, or a new leader, after which the pending commands go again. */
    private void onCluster(int msgTypeId, org.agrona.DirectBuffer buffer, int index, int length) {
        if (msgTypeId == TacacsClusterLink.NEW_LEADER_MSG) {
            for (int slot = 0; slot < pending.capacity(); slot++) {
                if (pending.inUse(slot)
                        && !cluster.toCluster.write(
                                TacacsClusterLink.COMMAND_MSG,
                                pending.commands,
                                TacacsAccountingPending.offset(slot),
                                pending.length[slot])) {
                    break; // the ring is full: the rest time out and their devices send them again
                }
            }
            return;
        }
        result.wrapAndApplyHeader(buffer, index, sbeHeaderDecoder);
        long route = result.correlationId();
        TacacsConnection c = agent.waiting(route);
        if (c == null) {
            return; // answered by its timeout already, or closed
        }
        int s = TacacsLink.session(route);
        TacacsAccountingOutcome outcome = result.outcome();
        boolean recorded = outcome == TacacsAccountingOutcome.APPLIED || outcome == TacacsAccountingOutcome.DUPLICATE;
        c.counters.increment(
                switch (outcome) {
                    case APPLIED -> TacacsAgent.Counter.ACCOUNTED;
                    case DUPLICATE -> TacacsAgent.Counter.ACCOUNTING_DUPLICATES;
                    case EXPORT_LAG -> TacacsAgent.Counter.ACCOUNTING_EXPORT_LAG;
                    default -> TacacsAgent.Counter.ACCOUNTING_UNSUPPORTED;
                });
        try {
            int seq = c.sessions.sequence(s) + 1;
            encoder.header(c.sessions.minorVersion(s), seq, TacacsDispatcher.flags(c), c.sessions.id(s));
            int written = encoder.acctReply(
                    replyView,
                    0,
                    recorded ? Tacacs.ACCT_STATUS_SUCCESS : Tacacs.ACCT_STATUS_ERROR,
                    recorded ? null : outcome == TacacsAccountingOutcome.EXPORT_LAG ? EXPORT_LAG : NOT_ACTIVE,
                    null);
            agent.send(c, replyView, reply, written);
            agent.end(c, s);
            c.flush();
            agent.closeIfDone(c);
        } catch (IOException e) {
            agent.failed(c, e);
        }
    }

    /** The session's record, if one waits for its commit, is forgotten: a late commit finds the session gone. */
    void forget(TacacsConnection c, int s) {
        if (pending == null) {
            return;
        }
        int slot = c.sessions.pending(s);
        if (slot >= 0) {
            pending.release(slot);
            c.sessions.pending(s, -1);
        }
    }

    /** Every record of a connection being closed is forgotten. */
    void forget(TacacsConnection c) {
        if (pending == null) {
            return;
        }
        for (int s = 0; s < c.sessions.capacity(); s++) {
            forget(c, s);
        }
    }
}

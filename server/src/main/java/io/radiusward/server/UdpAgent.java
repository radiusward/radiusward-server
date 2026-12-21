/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static io.radiusward.radius.codec.attributes.Ietf.PROXY_STATE;
import static io.radiusward.server.ServerStats.Counter;

import io.radiusward.protocol.AccountingCommandEncoder;
import io.radiusward.protocol.AccountingCommittedDecoder;
import io.radiusward.protocol.AccountingRejectedDecoder;
import io.radiusward.protocol.MessageHeaderDecoder;
import io.radiusward.protocol.MessageHeaderEncoder;
import io.radiusward.radius.codec.AccountingResponses;
import io.radiusward.radius.codec.DecodeStatus;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.codec.RadiusPacketEncoder;
import io.radiusward.radius.codec.VendorFormats;
import io.radiusward.radius.codec.attributes.AccountingAttributeExtractor;
import io.radiusward.radius.codec.attributes.AccountingFields;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import org.agrona.BufferUtil;
import org.agrona.DirectBuffer;
import org.agrona.concurrent.Agent;
import org.agrona.concurrent.MessageHandler;
import org.agrona.concurrent.UnsafeBuffer;
import org.agrona.concurrent.ringbuffer.RingBuffer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Owns the RADIUS UDP socket (ADR 0006, 0011). Per datagram: validate → NAS lookup → Request Authenticator
 * and Message-Authenticator → response cache → extract hot attributes → event keys → command into the
 * to-cluster ring buffer. Commit notifications come back through the other ring buffer; the response is
 * built from the pending slot and sent from this same socket.
 *
 * <p>Allocation-free per packet except for the sender address the JDK creates when the sender changes.
 * Never blocks: full rings or tables mean the packet is dropped and the NAS retransmits.
 */
final class UdpAgent implements Agent {

    private static final Logger LOG = LogManager.getLogger(UdpAgent.class);

    static final int COMMAND_MSG = 1;
    static final int COMMITTED_MSG = 2;
    static final int REJECTED_MSG = 3;
    /** From the cluster client: a new leader (or a new session); resubmit everything pending. */
    static final int NEW_LEADER_MSG = 4;

    private static final int RECEIVE_BATCH = 64;
    private static final long HOUSEKEEPING_INTERVAL_NS = 100_000_000L;

    private final ServerConfig config;
    private final NasRegistry registry;
    private final RingBuffer toCluster;
    private final RingBuffer fromCluster;
    private final ServerStats stats;
    private final NanoClock clock;

    private final UdpReceiver socket = new UdpReceiver("RADIUS accounting");
    private final UnsafeBuffer received = socket.received();
    private final UdpReceiver.Datagrams datagramHandler = this::onDatagram;
    /** {@code default}'s socket, then one per further virtual server (ADR 0074). */
    private VirtualServerSockets sockets = VirtualServerSockets.only(socket, datagramHandler);

    private VirtualServerStats virtualServerStats;
    /** Who each virtual server is (ADR 0074), shared with the workers and CoA; default only until set. */
    private VirtualServerDirectory directory = new VirtualServerDirectory(VirtualServers.only("0.0.0.0", 0, -1));
    /** The request being handled: its virtual server's entry (its user keys' salt, V3; its name in records, V4b). */
    private VirtualServerDirectory.Entry requestEntry;

    private long userSalt;

    private final ByteBuffer sendBuffer = BufferUtil.allocateDirectAligned(RadiusPacket.MAX_LENGTH, 64);
    private final UnsafeBuffer sending = new UnsafeBuffer(sendBuffer);
    private final UnsafeBuffer commandBuffer = new UnsafeBuffer(new byte[RadiusPacket.MAX_LENGTH + 256]);

    private final RadiusPacket packet = new RadiusPacket();
    private final RadiusAuthenticator authenticator = new RadiusAuthenticator();
    private final AccountingResponses responses = new AccountingResponses(authenticator);
    private final RequestVerifier verifier = new RequestVerifier(authenticator);
    private final RadiusPacketEncoder encoder = new RadiusPacketEncoder();
    private final AccountingAttributeExtractor extractor;
    private final AccountingFields fields = new AccountingFields();
    private final EventKeys keys = new EventKeys();
    private final DeviceIdentity device = new DeviceIdentity();
    private final ResponseCache cache = new ResponseCache();
    private final PendingTable pending;

    private final MessageHeaderEncoder headerEncoder = new MessageHeaderEncoder();
    private final MessageHeaderDecoder headerDecoder = new MessageHeaderDecoder();
    private final AccountingCommandEncoder commandEncoder = new AccountingCommandEncoder();
    private final AccountingCommittedDecoder committedDecoder = new AccountingCommittedDecoder();
    private final AccountingRejectedDecoder rejectedDecoder = new AccountingRejectedDecoder();
    private final MessageHandler notificationHandler = this::onNotification;

    private final int[] delayed;
    private int delayedHead;
    private int delayedCount;

    private final RadsecLink radsec;
    private final MessageHandler radsecHandler = this::onRadsec;

    private long now;
    private long nextHousekeeping;

    /** Time source, replaceable in tests. */
    interface NanoClock {
        long nanoTime();
    }

    UdpAgent(
            ServerConfig config,
            NasRegistry registry,
            VendorFormats vendorFormats,
            RingBuffer toCluster,
            RingBuffer fromCluster,
            ServerStats stats,
            NanoClock clock) {
        this(config, registry, vendorFormats, toCluster, fromCluster, stats, clock, null);
    }

    /** @param radsec the link to the RadSec agent (ADR 0034), {@code null} without RadSec */
    UdpAgent(
            ServerConfig config,
            NasRegistry registry,
            VendorFormats vendorFormats,
            RingBuffer toCluster,
            RingBuffer fromCluster,
            ServerStats stats,
            NanoClock clock,
            RadsecLink radsec) {
        this.radsec = radsec;
        this.config = config;
        this.registry = registry;
        this.toCluster = toCluster;
        this.fromCluster = fromCluster;
        this.stats = stats;
        this.clock = clock;
        this.extractor = new AccountingAttributeExtractor(vendorFormats);
        this.pending = new PendingTable(config.pendingCapacity());
        this.delayed = new int[Integer.highestOneBit(Math.max(1, config.pendingCapacity()) * 2)];
    }

    /**
     * The further virtual servers' accounting sockets (ADR 0074), before the agent starts: each answers with its own
     * NAS entries, and its replies leave from it.
     */
    void virtualServers(VirtualServers servers, VirtualServerStats counters, VirtualServerDirectory directory) {
        this.virtualServerStats = counters;
        this.directory = directory;
        this.sockets = VirtualServerSockets.of(
                socket,
                datagramHandler,
                servers,
                "accounting",
                VirtualServers.VirtualServer::accountingPort,
                (from, route, length) -> onPacket(from, null, route, length));
    }

    /**
     * The virtual servers after a reload (V5a): their sockets when the agent next receives; after the directory and
     * the NAS registry, so a packet on a new socket finds every table grown.
     */
    void virtualServersChanged(VirtualServers servers) {
        sockets.plan(servers);
    }

    /** The sockets of every virtual server and their state, for {@code /state} and the API; any thread. */
    java.util.List<VirtualServerSockets.Port> ports() {
        return sockets.ports();
    }

    /** Closes a port a virtual server moved away from (V5a); done when the agent next receives. */
    void closePort(int virtualServer, int port) {
        sockets.close(virtualServer, port);
    }

    @Override
    public void onStart() {
        try {
            socket.open(config.listenHost(), config.listenPort(), config.socketReceiveBuffer());
        } catch (IOException e) {
            throw new IllegalStateException(
                    "cannot bind RADIUS socket " + config.listenHost() + ":" + config.listenPort(), e);
        }
        sockets.openOthers(config.socketReceiveBuffer());
        stats.bound(true);
    }

    /** Port actually bound (useful when configured as 0). */
    int localPort() {
        return socket.localPort();
    }

    /** The accounting port of virtual server {@code index} actually bound; -1 before the agent started. */
    int localPort(int index) {
        return sockets.localPort(index);
    }

    @Override
    public int doWork() throws IOException {
        now = clock.nanoTime();
        // the cluster's word first: a new leader is taken in before new requests are read, so a request that arrives
        // with it (the first connect, or a thread not scheduled meanwhile) is submitted once, not resubmitted as well
        int work = fromCluster.read(notificationHandler, 256);
        work += sockets.receive(RECEIVE_BATCH);
        if (radsec != null) {
            // a stream's request waits in the ring while the pending table is full (the cluster is behind): the RadSec
            // agent then stops reading that connection and TCP holds the NAS back instead of a drop
            int room = Math.min(RECEIVE_BATCH, pending.capacity() - pending.size());
            if (room > 0) {
                work += radsec.toAccounting.read(radsecHandler, room);
            }
        }
        work += sendDelayed();
        if (now - nextHousekeeping >= 0) {
            housekeeping();
            nextHousekeeping = now + HOUSEKEEPING_INTERVAL_NS;
        }
        return work;
    }

    // ---- receive path ------------------------------------------------------------------------------

    private void onDatagram(InetSocketAddress from, int length) {
        onPacket(from, null, RadsecLink.UDP, length);
    }

    /** An Accounting-Request from a RadSec connection (ADR 0034): copied in and handled like a datagram. */
    private void onRadsec(int msgTypeId, DirectBuffer buffer, int index, int length) {
        NasClient nas = radsec.clients[buffer.getInt(index + 8)];
        if (nas == null) {
            return; // its entry was removed by a reload while the request waited: its connection is closing (S4)
        }
        int packetLength = socket.copyRadsec(buffer, index, length);
        onPacket(null, nas, buffer.getLong(index), packetLength);
    }

    /**
     * @param from the sender of a datagram, {@code null} for RadSec
     * @param radsecNas the NAS entry of a RadSec connection, {@code null} for a datagram (looked up by address)
     * @param route {@link RadsecLink#UDP} or the RadSec connection
     */
    private void onPacket(InetSocketAddress from, NasClient radsecNas, long route, int length) {
        stats.increment(Counter.RECEIVED);
        if (packet.wrap(received, 0, length) != DecodeStatus.OK) {
            stats.increment(Counter.MALFORMED);
            return;
        }
        int virtualServer =
                radsecNas != null ? registry.virtualServerOf(radsecNas) : sockets.virtualServer(route); // V5b
        NasClient nas = radsecNas != null ? radsecNas : registry.lookup(virtualServer, from.getAddress());
        if (radsecNas == null && nas != null && !nas.udp()) {
            nas = null; // nas.<name>.udp = false: over UDP it is as an unknown address
        }
        if (virtualServerStats != null) {
            virtualServerStats.accounting(virtualServer, nas == null);
            NasActivity activity = virtualServerStats.nas();
            long now = System.currentTimeMillis();
            if (nas != null) {
                activity.request(nas, from == null ? null : from.getAddress(), true, now);
            } else if (from != null) {
                activity.unknown(
                        activity.accountingSenders(),
                        from.getAddress(),
                        virtualServer,
                        NasActivity.ACCOUNTING,
                        packet,
                        now);
            }
        }
        requestEntry = directory.table().entry(virtualServer); // one read: its salt and name of one table
        userSalt = requestEntry.salt(); // its users are its own in the cluster (V3)
        if (packet.code() == RadiusCode.STATUS_SERVER) {
            statusServer(nas, from, route);
            return;
        }
        if (packet.code() != RadiusCode.ACCOUNTING_REQUEST) {
            stats.increment(Counter.NOT_ACCOUNTING);
            return;
        }
        if (nas == null) {
            stats.increment(Counter.UNKNOWN_NAS);
            return;
        }
        nas = verifier.verify(RequestVerifier.KIND_ACCOUNTING, packet, nas); // its previous secret too (V2c)
        int verdict = verifier.verdict();
        byte[] secret = nas.secret();
        switch (RequestVerifier.status(verdict)) {
            case RequestVerifier.OK -> {}
            case RequestVerifier.AUTHENTICATOR_FAILED -> {
                stats.increment(Counter.AUTHENTICATOR_FAILED);
                return;
            }
            default -> {
                stats.increment(Counter.MESSAGE_AUTHENTICATOR_FAILED);
                return;
            }
        }
        if (virtualServerStats != null && nas.identifiesByMac()) { // verified: its device is listed (ADR 0077)
            NasDevices devices = virtualServerStats.nas().devices();
            long mac = DeviceIdentity.mac(packet);
            devices.request(
                    nas,
                    mac,
                    from == null ? null : from.getAddress(),
                    true,
                    verifier.usedPrevious(),
                    System.currentTimeMillis());
            if (devices.refuses(nas, mac, registry.refusesUnknownDevices(nas))) { // blocked, or not registered
                devices.refused(nas, mac);
                stats.increment(Counter.DEVICE_REFUSED);
                return; // as an unknown address: no answer (RFC 2865)
            }
        }
        boolean respondWithMa = (verdict & RequestVerifier.RESPOND_WITH_MESSAGE_AUTHENTICATOR) != 0;
        long cacheKey = ResponseCache.requestKey(from, route, packet, received);
        if (answeredFromCache(cacheKey, from, route, secret, respondWithMa)) {
            return;
        }
        if (!readFields(nas)) {
            return;
        }
        computeKeys(nas);
        long correlationId = allocatePending(cacheKey, from, route, nas, respondWithMa);
        if (correlationId < 0) {
            return;
        }
        submit((int) correlationId, cacheKey, correlationId, encodeCommand(correlationId, nas));
    }

    /**
     * A retransmission: answered again when its command was committed, ignored while the first is still on its way,
     * and submitted again (true is then not returned) when it has waited longer than {@code resubmit.after}.
     *
     * @return whether the request is dealt with
     */
    private boolean answeredFromCache(
            long cacheKey, InetSocketAddress from, long route, byte[] secret, boolean respondWithMa) {
        long cached = cache.get(cacheKey);
        if (ResponseCache.state(cached) == ResponseCache.COMMITTED) {
            stats.increment(Counter.CACHE_HITS);
            send(from, route, responses.encode(packet, sending, 0, secret, respondWithMa));
            return true;
        }
        if (ResponseCache.state(cached) == ResponseCache.PENDING) {
            int previous = pending.slotOf(ResponseCache.correlationId(cached));
            if (previous >= 0
                    && now - pending.createdAt(previous)
                            < config.resubmitAfter().toNanos()) {
                stats.increment(Counter.RETRANSMIT_IN_FLIGHT); // the original is still on its way
                return true;
            }
            // pending for a while: the command may have been lost with a failed leader; submit it again,
            // the cluster's dedup makes that safe and a late commit of the old one is ignored
            if (previous >= 0) {
                pending.release(previous);
            }
            stats.increment(Counter.RESUBMITTED);
        }
        return false;
    }

    /**
     * The request's accounting fields into {@link #request}: the status type, Acct-Session-Id where one is needed
     * (RFC 2866 §5.5), times, 64-bit octets and the device behind a NAS entry that tells devices apart (ADR 0019).
     *
     * @return false when the request cannot be accounted (counted)
     */
    private boolean readFields(NasClient nas) {
        extractor.extract(packet, fields);
        if (!fields.has(AccountingFields.STATUS_TYPE)) {
            stats.increment(Counter.MALFORMED);
            return false;
        }
        Request r = request;
        r.statusType = fields.statusType();
        r.hasSessionId = fields.has(AccountingFields.SESSION_ID);
        if (!r.hasSessionId && r.statusType <= 3) { // Start, Stop, Interim need Acct-Session-Id
            stats.increment(Counter.MISSING_SESSION_ID);
            return false;
        }
        r.sessionTime = fields.has(AccountingFields.SESSION_TIME) ? fields.sessionTime() : 0;
        r.eventTimestamp = fields.has(AccountingFields.EVENT_TIMESTAMP) ? fields.eventTimestamp() : 0;
        r.inputOctets = octets64(AccountingFields.INPUT_OCTETS, AccountingFields.INPUT_GIGAWORDS, true);
        r.outputOctets = octets64(AccountingFields.OUTPUT_OCTETS, AccountingFields.OUTPUT_GIGAWORDS, false);
        r.presence = (fields.has(AccountingFields.SESSION_TIME) ? 1 : 0)
                | (fields.has(AccountingFields.EVENT_TIMESTAMP) ? 2 : 0);
        r.deviceLength = nas.identifiesDevices() ? device.resolve(nas, fields) : 0;
        r.deviceUnknown = nas.identifiesDevices() && r.deviceLength == 0;
        if (r.deviceUnknown) {
            stats.increment(Counter.IDENTITY_MISSING);
        } else if (r.deviceLength > 0 && device.fallback()) {
            stats.increment(Counter.IDENTITY_FALLBACK);
        }
        return true;
    }

    /** The session, exact and scope keys of {@link #request} ({@link EventKeys}). */
    private void computeKeys(NasClient nas) {
        Request r = request;
        keys.compute(
                nas.id(),
                device.buffer(),
                r.deviceLength,
                r.statusType,
                r.presence,
                r.sessionTime,
                r.eventTimestamp,
                r.inputOctets,
                r.outputOctets,
                fields.buffer(),
                r.hasSessionId ? fields.sessionIdOffset() : 0,
                r.hasSessionId ? fields.sessionIdLength() : 0);
    }

    /**
     * A pending entry for the answer, with the request's authenticator and Proxy-States.
     *
     * @return its correlation id, or -1 when the table is full or there are too many Proxy-States (counted)
     */
    private long allocatePending(
            long cacheKey, InetSocketAddress from, long route, NasClient nas, boolean respondWithMa) {
        long correlationId = pending.allocate(cacheKey, now, from, route, nas, packet.identifier(), respondWithMa);
        if (correlationId < 0) {
            stats.increment(Counter.PENDING_FULL);
            return -1;
        }
        int slot = (int) correlationId;
        pending.authenticator(slot, received, packet.authenticatorOffset());
        if (!copyProxyStates(slot)) {
            pending.release(slot);
            stats.increment(Counter.TOO_MANY_PROXY_STATES);
            return -1;
        }
        return correlationId;
    }

    /** The AccountingCommand into {@link #commandBuffer}; returns its length with the header. */
    private int encodeCommand(long correlationId, NasClient nas) {
        Request r = request;
        commandEncoder
                .wrapAndApplyHeader(commandBuffer, 0, headerEncoder)
                .correlationId(correlationId)
                .serverId(config.serverId())
                .nasId(keys.scope())
                .sessionKeyHi(keys.sessionHi())
                .sessionKeyLo(keys.sessionLo())
                .exactKeyHi(keys.exactHi())
                .exactKeyLo(keys.exactLo())
                .statusType(r.statusType)
                .sessionTime(r.sessionTime)
                .eventTimestamp(r.eventTimestamp)
                .inputOctets(r.inputOctets)
                .outputOctets(r.outputOctets)
                .nasClientId(nas.id())
                .identityFingerprint(nas.identityFingerprint())
                .idleTimeoutMinutes(nas.idleTimeoutMinutes())
                .userKey(
                        fields.has(AccountingFields.USER_NAME)
                                ? UserKeys.user(
                                        userSalt, fields.buffer(), fields.userNameOffset(), fields.userNameLength())
                                : 0)
                .deviceKey(
                        fields.has(AccountingFields.CALLING_STATION_ID)
                                ? UserKeys.device(
                                        fields.buffer(),
                                        fields.callingStationIdOffset(),
                                        fields.callingStationIdLength())
                                : 0);
        commandEncoder
                .flags()
                .clear()
                .sessionTimePresent((r.presence & 1) != 0)
                .eventTimestampPresent((r.presence & 2) != 0)
                .sessionIdPresent(r.hasSessionId)
                .deviceUnknown(r.deviceUnknown);
        if (r.hasSessionId) {
            commandEncoder.putSessionId(fields.buffer(), fields.sessionIdOffset(), fields.sessionIdLength());
        } else {
            commandEncoder.putSessionId(received, 0, 0);
        }
        commandEncoder.putRawAttributes(
                received, packet.attributesOffset(), packet.length() - RadiusPacket.HEADER_LENGTH);
        commandEncoder.putNasDevice(device.buffer(), 0, r.deviceLength);
        UnsafeBuffer virtualServer = requestEntry.nameBytes();
        commandEncoder.putVirtualServer(virtualServer, 0, virtualServer.capacity());
        return MessageHeaderEncoder.ENCODED_LENGTH + commandEncoder.encodedLength();
    }

    /** The command kept for a resubmission and written to the cluster; the cache then knows it as pending. */
    private void submit(int slot, long cacheKey, long correlationId, int commandLength) {
        pending.command(slot, commandBuffer, 0, commandLength);
        if (!toCluster.write(COMMAND_MSG, commandBuffer, 0, commandLength)) {
            pending.release(slot);
            stats.incrementShared(Counter.RING_FULL);
            return;
        }
        cache.put(
                cacheKey,
                ResponseCache.pendingOf(correlationId),
                now + config.pendingTimeout().toNanos());
        stats.increment(Counter.SUBMITTED);
    }

    /** The accounting fields of the request being handled: one per agent, reused, so nothing is allocated. */
    private static final class Request {
        long statusType;
        boolean hasSessionId;
        long sessionTime;
        long eventTimestamp;
        long inputOctets;
        long outputOctets;
        int presence;
        int deviceLength;
        boolean deviceUnknown;
    }

    private final Request request = new Request();

    private long octets64(int octetsField, int gigawordsField, boolean input) {
        if (!fields.has(octetsField)) {
            return 0;
        }
        long octets = input ? fields.inputOctets() : fields.outputOctets();
        long giga = fields.has(gigawordsField) ? (input ? fields.inputGigawords() : fields.outputGigawords()) : 0;
        return ((giga & 0xFFFF_FFFFL) << 32) | (octets & 0xFFFF_FFFFL);
    }

    private boolean copyProxyStates(int slot) {
        int position = packet.attributesOffset();
        int end = packet.attributesEnd();
        while (position < end) {
            int attributeLength = received.getByte(position + 1) & 0xFF;
            if ((received.getByte(position) & 0xFF) == PROXY_STATE
                    && !pending.addProxyState(slot, received, position, attributeLength)) {
                return false;
            }
            position += attributeLength;
        }
        return true;
    }

    // ---- commit path -------------------------------------------------------------------------------

    private void onNotification(int msgTypeId, DirectBuffer buffer, int index, int length) {
        if (msgTypeId == NEW_LEADER_MSG) {
            resubmitPending();
            return;
        }
        headerDecoder.wrap(buffer, index);
        if (msgTypeId == COMMITTED_MSG) {
            committedDecoder.wrapAndApplyHeader(buffer, index, headerDecoder);
            int slot = pending.slotOf(committedDecoder.correlationId());
            if (slot < 0) {
                stats.increment(Counter.LATE_COMMITS);
                return;
            }
            switch (committedDecoder.outcome()) {
                case DUPLICATE -> stats.increment(Counter.DUPLICATES);
                case STALE -> stats.increment(Counter.STALE);
                default -> stats.increment(Counter.COMMITTED);
            }
            long delay = config.debugResponseDelay().toNanos();
            if (delay > 0) {
                pending.readyAt(slot, now + delay);
                delayed[(delayedHead + delayedCount++) & (delayed.length - 1)] = slot;
            } else {
                respond(slot);
            }
        } else if (msgTypeId == REJECTED_MSG) {
            rejectedDecoder.wrapAndApplyHeader(buffer, index, headerDecoder);
            int slot = pending.slotOf(rejectedDecoder.correlationId());
            stats.increment(Counter.REJECTED);
            if (slot >= 0) {
                cache.remove(pending.cacheKey(slot)); // stay silent; let the NAS retry later
                pending.release(slot);
            }
        }
    }

    /**
     * Commands offered to a leader that died before committing are gone; resubmit every pending one right away
     * instead of waiting for NAS retransmissions (Phase 2, P2.3). Duplicates of commands the old leader did
     * commit are answered as DUPLICATE by the cluster.
     */
    private void resubmitPending() {
        for (int slot = 0, n = pending.capacity(); slot < n; slot++) {
            if (!pending.inUse(slot) || pending.readyAt(slot) != 0) {
                continue; // free, or already committed and only waiting for the debug delay
            }
            int length = pending.commandLength(slot);
            if (length == 0) {
                continue; // too large to keep; the NAS retransmit will be resubmitted (ADR 0011)
            }
            if (toCluster.write(COMMAND_MSG, pending.commands(slot), pending.commandOffset(slot), length)) {
                stats.increment(Counter.RESUBMITTED_ON_NEW_LEADER);
            } else {
                stats.incrementShared(Counter.RING_FULL);
                return;
            }
        }
    }

    private void respond(int slot) {
        NasClient nas = pending.nas(slot);
        encoder.wrap(sending, 0).header(RadiusCode.ACCOUNTING_RESPONSE, pending.identifier(slot));
        int proxyEnd = pending.proxyStateOffset(slot) + pending.proxyStateLength(slot);
        for (int p = pending.proxyStateOffset(slot); p < proxyEnd; ) {
            encoder.rawAttribute(pending.proxyStates(slot), p);
            p += pending.proxyStates(slot).getByte(p + 1) & 0xFF;
        }
        int ma = pending.withMessageAuthenticator(slot) ? encoder.messageAuthenticator() : -1;
        int length = encoder.finish();
        authenticator.signResponse(sending, 0, length, ma, pending.authenticators(), slot * 16, nas.secret());
        send(pending.sender(slot), pending.route(slot), length);
        cache.put(
                pending.cacheKey(slot),
                ResponseCache.COMMITTED,
                now + config.responseCacheTtl().toNanos());
        pending.release(slot);
    }

    /**
     * Status-Server on the accounting port (RFC 5997): answered with an Accounting-Response only when a valid
     * Message-Authenticator proves the NAS and the RADIUS server is connected to the cluster — a NAS that sees no answer
     * fails over, exactly when it should. Never cached, never sent to the cluster.
     */
    private void statusServer(NasClient nas, InetSocketAddress from, long route) {
        if (nas == null) {
            stats.increment(Counter.UNKNOWN_NAS);
            return;
        }
        nas = verifier.verify(RequestVerifier.KIND_STATUS_SERVER, packet, nas);
        if (verifier.verdict() != RequestVerifier.OK || !stats.connected()) {
            stats.increment(Counter.STATUS_SERVER_IGNORED);
            return;
        }
        stats.increment(Counter.STATUS_SERVER);
        send(from, route, responses.encode(packet, sending, 0, nas.secret(), true));
    }

    private int sendDelayed() {
        int sent = 0;
        while (delayedCount > 0) {
            int slot = delayed[delayedHead];
            if (!pending.inUse(slot)) {
                delayedHead = (delayedHead + 1) & (delayed.length - 1);
                delayedCount--;
                continue;
            }
            if (pending.readyAt(slot) - now > 0) {
                break;
            }
            delayedHead = (delayedHead + 1) & (delayed.length - 1);
            delayedCount--;
            respond(slot);
            sent++;
        }
        return sent;
    }

    /** From this socket, or back to the RadSec connection the request came from. */
    private void send(InetSocketAddress to, long route, int length) {
        stats.increment(
                RadsecLink.sendReply(
                                radsec == null ? null : radsec.fromAccounting,
                                sockets.channel(route),
                                sendBuffer,
                                sending,
                                length,
                                to,
                                route)
                        ? Counter.RESPONSES_SENT
                        : Counter.SEND_FAILED);
    }

    // ---- housekeeping ------------------------------------------------------------------------------

    private void housekeeping() {
        long timeout = config.pendingTimeout().toNanos();
        for (int slot = 0, n = pending.capacity(); slot < n; slot++) {
            if (pending.inUse(slot) && pending.readyAt(slot) == 0 && now - pending.createdAt(slot) > timeout) {
                // no commit in time: forget it so the next NAS retransmit is submitted again
                if (ResponseCache.correlationId(cache.get(pending.cacheKey(slot))) == pendingCorrelation(slot)) {
                    cache.remove(pending.cacheKey(slot));
                }
                pending.release(slot);
                stats.increment(Counter.TIMED_OUT);
            }
        }
        cache.evict(now);
        stats.gauges(pending.size(), cache.size());
    }

    private long pendingCorrelation(int slot) {
        return pending.correlationId(slot);
    }

    @Override
    public void onClose() {
        stats.bound(false);
        sockets.close();
    }

    @Override
    public String roleName() {
        return "radius-udp-" + config.serverId();
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.management.PrometheusWriter;
import io.radiusward.tacacs.codec.AuthorRequest;
import io.radiusward.tacacs.codec.Obfuscation;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsEncoder;
import io.radiusward.tacacs.codec.TacacsPacket;
import io.radiusward.tacacs.codec.TacacsStatus;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicIntegerArray;
import javax.net.ssl.SSLEngine;
import org.agrona.concurrent.Agent;
import org.agrona.concurrent.UnsafeBuffer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * TACACS+ (RFC 8907, ADR 0070) on one thread: a non-blocking selector with a TLS 1.3 listener (RFC 9887, client
 * certificates required, the connection bound to its device after the handshake) and a plain listener (bound to the
 * device of its source address when accepted, which must have a key), both built like the {@link RadsecAgent}. Never
 * blocks: a peer that does not read its replies is disconnected, a malformed packet closes the connection.
 *
 * <p>Each packet is checked whole: its header (version, type, sequence number, length against {@code tacacs.max.body}),
 * the obfuscation flag against the transport (set over TLS, never over plain TCP), the body revealed with the device's
 * key and checked against its layout. Single-connection mode (RFC 8907 §4.3) when the device asks for it and
 * {@code tacacs.single.connect} allows it; otherwise the connection closes after its session.
 *
 * <p>The agent owns the sockets, the connections and their sessions, and answers a packet that reaches no service
 * (out of sequence, a service not available on this RADIUS server) with that service's ERROR. The services are
 * {@link TacacsLogins} (authentication, RFC 8907 §5, decided by the auth agent's workers), authorization (§6, decided
 * by the {@link TacacsAuthorizer}s) and {@link TacacsAccounting} (§7, committed by the cluster).
 */
final class TacacsAgent implements Agent {

    private static final Logger LOG = LogManager.getLogger(TacacsAgent.class);
    private static final long HOUSEKEEPING_INTERVAL_NS = 100_000_000L;

    /** Room for a reply: a header and a REPLY or RESPONSE with a message. */
    static final int REPLY_CAPACITY = 4096;

    enum Counter {
        CONNECTIONS_ACCEPTED,
        /** Every connection slot taken ({@code tacacs.connections}). */
        CONNECTIONS_REFUSED,
        /** The device holds {@code tacacs.connections.per.device} connections already. */
        DEVICE_LIMIT,
        HANDSHAKES_FAILED,
        HANDSHAKES_RESUMED,
        /** A handshake dropped because every handshake thread was busy and their queue full. */
        HANDSHAKE_POOL_FULL,
        /** No device for the address or certificate, or the device does not allow this transport. */
        NAS_REFUSED,
        /** A connection that asked for, and got, single-connection mode. */
        SINGLE_CONNECT,
        AUTHENTICATION,
        AUTHORIZATION,
        ACCOUNTING,
        /** A header or body that does not parse (over plain TCP, often a wrong key): the connection closed. */
        MALFORMED,
        /** A packet longer than {@code tacacs.max.body}: the connection closed. */
        TOO_LONG,
        /** Obfuscated over TLS, or in clear over plain TCP: the connection closed. */
        OBFUSCATION_MISMATCH,
        /** A packet out of sequence for its session: answered with ERROR. */
        BAD_SEQUENCE,
        /** An authentication START with the wrong minor version for its type (RFC 8907 §5.4.2): ERROR. */
        BAD_VERSION,
        /** A login handed to the workers as an Access-Request. */
        LOGINS,
        PASSED,
        FAILED,
        /** A GETUSER or GETPASS prompt of an interactive login. */
        PROMPTS,
        /** A login the device gave up (CONTINUE with the abort flag). */
        ABORTED,
        /** An action, type or {@code enable} level not supported: FAIL (RFC 8907 §5.4.2). */
        NOT_SUPPORTED,
        /** Every session slot of the connection taken ({@code tacacs.sessions.per.connection}): ERROR. */
        SESSIONS_REFUSED,
        /** The workers' ring full: ERROR. */
        AUTH_BUSY,
        /** No answer from the workers within {@code tacacs.auth.timeout}: ERROR. */
        AUTH_TIMEOUTS,
        /** The user did not type the name or password within {@code tacacs.session.timeout}: the session ended. */
        SESSION_TIMEOUTS,
        /** An authorization request permitted (PASS_ADD). */
        AUTHORIZED,
        /** An authorization request denied by the rules (FAIL). */
        DENIED,
        /** An authorization the workers could not decide (a store unavailable): ERROR. */
        AUTHORIZATION_ERRORS,
        /** An accounting record committed by the cluster: SUCCESS. */
        ACCOUNTED,
        /** An accounting record the cluster had committed before (a retransmission): SUCCESS. */
        ACCOUNTING_DUPLICATES,
        /** An accounting record before state version 10 is active (ADR 0005): ERROR, not recorded. */
        ACCOUNTING_UNSUPPORTED,
        /** An accounting record while a required sink is over its lag (ADR 0017): ERROR, not recorded. */
        ACCOUNTING_EXPORT_LAG,
        /** An accounting record too long for a pending command: ERROR. */
        RECORD_TOO_LONG,
        REPLIES,
        TIMED_OUT,
        CONNECTIONS_CLOSED
    }

    private static final byte[] NO_AUTHENTICATION =
            "TACACS+ authentication is not available".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_ANSWER = "no answer from the identity stores".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_AUTHORIZATION =
            "TACACS+ authorization is not available".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_COMMIT = "no answer from the cluster".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_ACCOUNTING =
            "TACACS+ accounting is not available".getBytes(StandardCharsets.US_ASCII);

    private final TacacsConfig config;
    private final NasRegistry registry;
    private final UdpAgent.NanoClock clock;
    private final String[] names;
    private final TacacsConfig.Device[] devices;
    private final Map<String, Integer> tlsIndex = new TreeMap<>();
    private final Map<String, Integer> plainIndex = new TreeMap<>();
    private final List<NasClient> certificateOnly;
    private final PeerSlots<TacacsConnection> connections;
    private final HandshakeTasks tasks;
    private final EnumCounters<Counter> tlsCounts = new EnumCounters<>(Counter.class);
    private final EnumCounters<Counter> plainCounts = new EnumCounters<>(Counter.class);
    /**
     * Answers from the workers for a session or connection that has gone (answered by a timeout, or closed); not by
     * transport, since the connection whose slot a route names may be gone or another one now.
     */
    private final java.util.concurrent.atomic.AtomicLong staleReplies = new java.util.concurrent.atomic.AtomicLong();

    private final TacacsConnection.Handshakes handshakes = this::established;
    private final TacacsConnection.Packets packets = this::packet;
    private final java.util.function.Consumer<SelectionKey> keyHandler = this::onKey;

    /** The packet being handled: wrapped by {@link #packet}, read by the services. */
    private final TacacsPacket header = new TacacsPacket();

    private final TacacsLogins logins;
    private final TacacsAuthorizations authorizations; // null: no rules file, authorization answered with ERROR
    private final TacacsAccounting accounting;
    private final AuthorRequest author = new AuthorRequest();
    private final Obfuscation obfuscation = new Obfuscation();
    private final TacacsEncoder encoder = new TacacsEncoder();
    private final ByteBuffer reply = ByteBuffer.allocate(REPLY_CAPACITY);
    private final UnsafeBuffer replyView = new UnsafeBuffer(reply);

    /** A listener of a virtual server, over TLS or plain, attached to its key (ADR 0074, V5d). */
    private record Listener(int virtualServer, boolean tls, ServerSocketChannel channel) {}

    private ServerSocketChannel tlsServer;
    private ServerSocketChannel plainServer;
    /** The listeners of virtual servers other than {@code default}, opened at start. */
    private final List<Listener> others = new java.util.ArrayList<>();

    private VirtualServers virtualServers = VirtualServers.only("0.0.0.0", 0, -1);
    private Selector selector;
    private volatile boolean bound;
    private long now;
    private long nextHousekeeping;

    /**
     * @param link to the auth agent, whose workers decide logins; {@code null} without authentication
     * @param authorizations to the workers that decide authorization requests; {@code null} without rules
     * @param cluster to the cluster, which commits accounting records; {@code null}: accounting answered with ERROR
     * @param serverId this RADIUS server's id, in the commands
     */
    TacacsAgent(
            TacacsConfig config,
            NasRegistry registry,
            UdpAgent.NanoClock clock,
            TacacsLink link,
            TacacsAuthorizations authorizations,
            TacacsClusterLink cluster,
            int serverId) {
        this.authorizations = authorizations;
        this.config = config;
        this.registry = registry;
        this.clock = clock;
        this.names = config.deviceNames().toArray(String[]::new);
        int[] deviceIds = new int[names.length];
        for (int i = 0; i < names.length; i++) {
            String name = names[i];
            deviceIds[i] = registry.clients().stream()
                    .filter(n -> n.name().equals(name))
                    .mapToInt(NasClient::id)
                    .findFirst()
                    .orElse(0);
        }
        this.logins = new TacacsLogins(this, header, link, names);
        this.accounting = new TacacsAccounting(this, header, cluster, config.accountingPending(), serverId, deviceIds);
        this.devices = new TacacsConfig.Device[names.length];
        for (int i = 0; i < names.length; i++) {
            devices[i] = config.devices().get(names[i]);
            if (devices[i].tls()) {
                tlsIndex.put(names[i], i);
            }
            if (devices[i].key() != null) {
                plainIndex.put(names[i], i);
            }
        }
        this.certificateOnly = PeerSlots.certificateOnly(registry, tlsIndex);
        this.connections = new PeerSlots<>(config.connections(), new AtomicIntegerArray(Math.max(1, names.length)));
        this.tasks = new HandshakeTasks(config.handshakeThreads(), config.connections());
    }

    /** The virtual servers whose TACACS+ listeners it opens besides {@code default}'s; before it starts. */
    void virtualServers(VirtualServers servers) {
        this.virtualServers = servers;
    }

    @Override
    public void onStart() {
        try {
            open();
        } catch (RuntimeException e) {
            failed = true; // said at once: nothing waits for a listener that will never bind
            throw e;
        }
    }

    /** Whether opening a listener failed: the agent stopped, its ports are not served. */
    private volatile boolean failed;

    boolean failed() {
        return failed;
    }

    private void open() {
        String where = config.host() + ":" + config.tlsPort();
        try {
            selector = Selector.open();
            if (config.tlsPort() >= 0) {
                tlsServer = listen(config.host(), config.tlsPort(), 0, true);
                LOG.info("listening for TACACS+ over TLS on {}", tlsServer.getLocalAddress());
            }
            if (config.plainPort() >= 0) {
                where = config.host() + ":" + config.plainPort();
                plainServer = listen(config.host(), config.plainPort(), 0, false);
                LOG.info("listening for plain TACACS+ on {}", plainServer.getLocalAddress());
            }
            for (VirtualServers.VirtualServer v : virtualServers.all()) {
                String prefix = "virtual-server." + v.name() + ".";
                if (v.index() > 0 && v.tacacsTlsPort() >= 0) {
                    if (config.credentials() == null) {
                        throw new IllegalStateException(prefix + "tacacs.tls.port: no NAS entry uses TACACS+ over TLS"
                                + " (nas.<name>.tacacs = true), so there is no server certificate to offer");
                    }
                    where = v.host() + ":" + v.tacacsTlsPort() + " (" + prefix + "tacacs.tls.port)";
                    LOG.info(
                            "listening for TACACS+ over TLS of virtual server {} on {}",
                            v.name(),
                            listen(v.host(), v.tacacsTlsPort(), v.index(), true).getLocalAddress());
                }
                if (v.index() > 0 && v.tacacsPlainPort() >= 0) {
                    where = v.host() + ":" + v.tacacsPlainPort() + " (" + prefix + "tacacs.plain.port)";
                    LOG.info(
                            "listening for plain TACACS+ of virtual server {} on {}",
                            v.name(),
                            listen(v.host(), v.tacacsPlainPort(), v.index(), false)
                                    .getLocalAddress());
                }
            }
            bound = true;
        } catch (IOException e) {
            throw new IllegalStateException("cannot bind TACACS+ socket " + where, e);
        }
    }

    private ServerSocketChannel listen(String host, int port, int virtualServer, boolean tls) throws IOException {
        ServerSocketChannel s = ServerSocketChannel.open();
        try {
            s.bind(new InetSocketAddress(host, port), 128);
            s.configureBlocking(false);
            Listener listener = new Listener(virtualServer, tls, s);
            s.register(selector, SelectionKey.OP_ACCEPT, listener);
            if (virtualServer > 0) {
                others.add(listener);
            }
            return s;
        } catch (IOException e) {
            s.close(); // not bound: nothing else would close it
            throw e;
        }
    }

    /** The TLS ({@code true}) or plain port virtual server {@code virtualServer} listens on; -1 for none. */
    int localPort(int virtualServer, boolean tls) {
        if (virtualServer == 0) {
            return localPort(tls);
        }
        for (Listener l : others) {
            if (l.virtualServer() == virtualServer && l.tls() == tls) {
                try {
                    return ((InetSocketAddress) l.channel().getLocalAddress()).getPort();
                } catch (IOException e) {
                    return -1;
                }
            }
        }
        return -1;
    }

    /** The TLS ({@code true}) or plain port actually bound; -1 without that listener. */
    int localPort(boolean tls) {
        ServerSocketChannel s = tls ? tlsServer : plainServer;
        try {
            return s == null ? -1 : ((InetSocketAddress) s.getLocalAddress()).getPort();
        } catch (IOException e) {
            return -1;
        }
    }

    @Override
    public int doWork() throws IOException {
        now = clock.nanoTime();
        int work = 0;
        work += selector.selectNow(keyHandler); // without the selected-key set's iterator: no allocation
        work += resumeHandshakes();
        work += logins.read();
        if (authorizations != null) {
            work += decided();
        }
        work += accounting.read();
        if (now - nextHousekeeping >= 0) {
            housekeeping();
            nextHousekeeping = now + HOUSEKEEPING_INTERVAL_NS;
        }
        return work;
    }

    /** The agent's clock, read once per {@link #doWork}; the services time their sessions by it. */
    long now() {
        return now;
    }

    /** One ready key: a listener to accept from, or a connection to read and write. */
    private void onKey(SelectionKey key) {
        if (!key.isValid()) {
            return;
        }
        if (key.isAcceptable() && key.attachment() instanceof Listener l) {
            try {
                accept(l);
            } catch (IOException e) {
                LOG.warn("accepting a TACACS+ connection: {}", e.toString());
            }
        } else if (key.attachment() instanceof TacacsConnection c) {
            try {
                if (key.isReadable() && !c.read(now)) {
                    close(c);
                    return;
                }
                if (key.isValid() && key.isWritable()) {
                    c.flush();
                }
                closeIfDone(c);
            } catch (IOException e) {
                failed(c, e);
            }
        }
    }

    /** Closes a connection whose session is over, once its last reply is written. */
    void closeIfDone(TacacsConnection c) {
        if (c.closing && c.drained()) {
            close(c);
        }
    }

    /** A connection broke, or its handshake failed: closed. */
    void failed(TacacsConnection c, IOException e) {
        if (c.tls() && c.device < 0 && !(e instanceof RadsecPeers.Refused)) {
            c.counters.increment(Counter.HANDSHAKES_FAILED);
            LOG.debug("TACACS+ handshake with {} failed: {}", c.remote, e.getMessage());
        }
        close(c);
    }

    /** Connections whose handshake tasks are done, driven on from where they waited. */
    private int resumeHandshakes() {
        int work = 0;
        Object waiting;
        while ((waiting = tasks.poll()) != null) {
            work++;
            if (waiting instanceof TacacsConnection c && connections.holds(c.index, c)) {
                try {
                    if (!c.resume(now)) {
                        close(c);
                    } else {
                        closeIfDone(c);
                    }
                } catch (IOException e) {
                    failed(c, e);
                }
            }
        }
        return work;
    }

    private void accept(Listener listener) throws IOException {
        boolean tls = listener.tls();
        EnumCounters<Counter> counts = tls ? tlsCounts : plainCounts;
        SocketChannel channel;
        while ((channel = listener.channel().accept()) != null) {
            int device = -1;
            if (!tls) { // bound to its device at once: the address must belong to one with a key, of its listener's
                NasClient nas = registry.lookup(
                        listener.virtualServer(), ((InetSocketAddress) channel.getRemoteAddress()).getAddress());
                Integer index = nas == null ? null : plainIndex.get(nas.name());
                if (index == null) {
                    counts.increment(Counter.NAS_REFUSED);
                    LOG.info(
                            "plain TACACS+ connection from {} refused: {}",
                            channel.getRemoteAddress(),
                            nas == null ? "no NAS entry for the address" : "NAS entry " + nas.name() + " has no key");
                    channel.close();
                    continue;
                }
                device = index;
                if (connections.peersOf(device) >= config.connectionsPerDevice()) {
                    counts.increment(Counter.DEVICE_LIMIT);
                    channel.close();
                    continue;
                }
            }
            int slot = connections.free();
            if (slot < 0) {
                counts.increment(Counter.CONNECTIONS_REFUSED);
                channel.close();
                continue;
            }
            channel.configureBlocking(false);
            channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
            channel.setOption(StandardSocketOptions.SO_KEEPALIVE, true);
            SSLEngine engine = null;
            if (tls) {
                engine = config.credentials().current().createSSLEngine();
                engine.setUseClientMode(false);
                engine.setNeedClientAuth(true);
                engine.setEnabledProtocols(TacacsConfig.VERSIONS.toArray(String[]::new));
            }
            TacacsConnection c = new TacacsConnection(
                    slot,
                    connections.generation(slot),
                    channel,
                    engine,
                    now,
                    config.maxBody(),
                    config.sessionsPerConnection(),
                    counts,
                    handshakes,
                    packets,
                    tasks);
            if (engine != null) {
                engine.beginHandshake();
            }
            c.virtualServer = listener.virtualServer();
            c.key = channel.register(selector, SelectionKey.OP_READ, c);
            connections.open(slot, c);
            if (device >= 0) {
                c.device = device;
                connections.established(device);
            }
            counts.increment(Counter.CONNECTIONS_ACCEPTED);
        }
    }

    /** The TLS handshake is done: the connection belongs to the device of its address or certificate, if allowed. */
    private void established(TacacsConnection c) throws IOException {
        int device = RadsecPeers.bind(
                registry,
                c.virtualServer, // its listener's devices only
                c.engine,
                c.remote,
                tlsIndex,
                name -> devices[tlsIndex.get(name)].identity(),
                certificateOnly,
                "TACACS+");
        if (device < 0) {
            c.counters.increment(Counter.NAS_REFUSED);
            throw new RadsecPeers.Refused();
        }
        if (connections.peersOf(device) >= config.connectionsPerDevice()) {
            c.counters.increment(Counter.DEVICE_LIMIT);
            throw new RadsecPeers.Refused();
        }
        c.device = device;
        connections.established(device);
        if (c.engine.getSession().getCreationTime() < c.acceptedAt) {
            c.counters.increment(Counter.HANDSHAKES_RESUMED); // a session from an earlier connection
        }
    }

    /**
     * One whole packet of a connection bound to its device: its header checked, its body revealed, and the packet
     * handed to its session or, when it starts one, to its service.
     */
    private void packet(TacacsConnection c, UnsafeBuffer buffer, int offset, int length) throws IOException {
        TacacsStatus status = header.wrapRequest(buffer, offset, length, config.maxBody());
        if (status != TacacsStatus.OK) {
            c.counters.increment(status == TacacsStatus.TOO_LONG ? Counter.TOO_LONG : Counter.MALFORMED);
            throw new IOException("TACACS+ header: " + status);
        }
        if (header.unencrypted() != c.tls()) { // RFC 9887 §3.4: in clear over TLS; RFC 8907 §4.5: never in clear
            c.counters.increment(Counter.OBFUSCATION_MISMATCH);
            throw new IOException(c.tls() ? "obfuscated TACACS+ over TLS" : "unobfuscated plain TACACS+");
        }
        if (!c.tls()) {
            obfuscation.apply(header, buffer, devices[c.device].key());
        }
        if (c.single == TacacsConnection.SINGLE_UNKNOWN) {
            c.single = config.singleConnect() && header.singleConnect()
                    ? TacacsConnection.SINGLE_YES
                    : TacacsConnection.SINGLE_NO;
            if (c.single == TacacsConnection.SINGLE_YES) {
                c.counters.increment(Counter.SINGLE_CONNECT);
            }
        }
        int type = header.type();
        c.counters.increment(
                switch (type) {
                    case Tacacs.TYPE_AUTHENTICATION -> Counter.AUTHENTICATION;
                    case Tacacs.TYPE_AUTHORIZATION -> Counter.AUTHORIZATION;
                    default -> Counter.ACCOUNTING;
                });
        int seq = header.sequenceNumber();
        int session = c.sessions.find(header.sessionId());
        if (seq == 255) { // RFC 8907 §4.1: never wraps; the session ends, unanswered
            c.counters.increment(Counter.BAD_SEQUENCE);
            if (session >= 0) {
                end(c, session);
            }
            return;
        }
        if (session >= 0) {
            logins.proceed(c, buffer, session, type, seq);
            return;
        }
        if (seq != 1) { // a session that never started, or has ended
            c.counters.increment(Counter.BAD_SEQUENCE);
            error(c, type);
            return;
        }
        if (c.single != TacacsConnection.SINGLE_YES && c.sessions.open() > 0) {
            c.counters.increment(Counter.BAD_SEQUENCE);
            throw new IOException("a second TACACS+ session without single-connection mode");
        }
        switch (type) {
            case Tacacs.TYPE_AUTHENTICATION -> logins.start(c, buffer);
            case Tacacs.TYPE_AUTHORIZATION -> authorize(c, buffer, offset, length);
            default -> accounting.account(c, buffer);
        }
    }

    // ---- authorization (RFC 8907 §6) ----------------------------------------------------------------------------

    /**
     * An authorization REQUEST, the first packet of its session: its body checked, then to the workers as it arrived;
     * answered when they have decided ({@link #decided}).
     *
     * @throws IOException on a malformed body, which closes the connection
     */
    private void authorize(TacacsConnection c, UnsafeBuffer buffer, int offset, int length) throws IOException {
        TacacsStatus body = author.wrap(buffer, header.bodyOffset(), header.bodyLength());
        if (body != TacacsStatus.OK) {
            c.counters.increment(Counter.MALFORMED);
            throw new IOException("TACACS+ body: " + body);
        }
        if (authorizations == null) {
            error(c, Tacacs.TYPE_AUTHORIZATION); // no rules on this RADIUS server
            return;
        }
        int s = c.sessions.start(
                header.sessionId(),
                Tacacs.TYPE_AUTHORIZATION,
                header.minorVersion(),
                author.privilegeLevel(),
                false,
                now);
        if (s < 0) {
            c.counters.increment(Counter.SESSIONS_REFUSED);
            error(c, Tacacs.TYPE_AUTHORIZATION);
            return;
        }
        int slot = length <= authorizations.requestSize ? authorizations.allocate() : -1;
        if (slot >= 0) {
            authorizations.requests.putBytes(authorizations.requestOffset(slot), buffer, offset, length);
            authorizations.requestLength[slot] = length;
            authorizations.route[slot] = TacacsLink.route(c.index, c.generation, s, c.sessions.generation(s));
            authorizations.device[slot] = c.device;
            authorizations.flags[slot] = flags(c);
            if (!authorizations.work.offer(authorizations.ids[slot])) {
                authorizations.release(slot);
                slot = -1;
            }
        }
        if (slot < 0) {
            c.counters.increment(Counter.AUTH_BUSY);
            end(c, s);
            error(c, Tacacs.TYPE_AUTHORIZATION);
            return;
        }
        c.sessions.waitFor(s, TacacsSessions.IN_FLIGHT, header.sequenceNumber(), now);
    }

    /** The workers' decisions, sent to the sessions that still wait for them. */
    private int decided() {
        int work = 0;
        for (Integer id = authorizations.done.poll(); id != null; id = authorizations.done.poll()) {
            work++;
            int slot = id;
            long route = authorizations.route[slot];
            TacacsConnection c = waiting(route);
            int length = authorizations.replyLength[slot];
            if (c != null) {
                UnsafeBuffer view = authorizations.replyViews[slot];
                int status = view.getByte(Tacacs.HEADER_LENGTH) & 0xFF;
                c.counters.increment(
                        status == Tacacs.AUTHOR_STATUS_PASS_ADD
                                ? Counter.AUTHORIZED
                                : status == Tacacs.AUTHOR_STATUS_FAIL ? Counter.DENIED : Counter.AUTHORIZATION_ERRORS);
                try {
                    send(c, view, authorizations.replies[slot], length);
                    end(c, TacacsLink.session(route));
                    c.flush();
                    closeIfDone(c);
                } catch (IOException e) {
                    failed(c, e);
                }
            }
            authorizations.release(slot);
        }
        return work;
    }

    // ---- sessions and replies, for the services -----------------------------------------------------------------

    /** The session's last answer, an ERROR of its own service, which ends it. */
    void sessionError(TacacsConnection c, int s, int seq, byte[] message) throws IOException {
        int type = c.sessions.type(s);
        if (type == Tacacs.TYPE_AUTHENTICATION) {
            logins.finish(c, s, seq, Tacacs.AUTHEN_STATUS_ERROR, message);
            return;
        }
        encoder.header(c.sessions.minorVersion(s), seq, flags(c), c.sessions.id(s));
        send(
                c,
                type == Tacacs.TYPE_AUTHORIZATION
                        ? encoder.authorResponse(replyView, 0, Tacacs.AUTHOR_STATUS_ERROR, null, 0, message, null)
                        : encoder.acctReply(replyView, 0, Tacacs.ACCT_STATUS_ERROR, message, null),
                seq);
        end(c, s);
    }

    /** Answers the packet {@link #header} holds with its service's ERROR status, which ends the session. */
    void error(TacacsConnection c, int type) throws IOException {
        error(c, type, NO_AUTHENTICATION);
    }

    /** ERROR; {@code authenticationMessage} is the server message of an authentication REPLY. */
    void error(TacacsConnection c, int type, byte[] authenticationMessage) throws IOException {
        int seq = header.sequenceNumber() + 1;
        encoder.header(header.minorVersion(), seq, flags(c), header.sessionId());
        int length = switch (type) {
            case Tacacs.TYPE_AUTHENTICATION ->
                encoder.authenReply(replyView, 0, Tacacs.AUTHEN_STATUS_ERROR, 0, authenticationMessage, null);
            case Tacacs.TYPE_AUTHORIZATION ->
                encoder.authorResponse(replyView, 0, Tacacs.AUTHOR_STATUS_ERROR, null, 0, NO_AUTHORIZATION, null);
            default -> encoder.acctReply(replyView, 0, Tacacs.ACCT_STATUS_ERROR, NO_ACCOUNTING, null);
        };
        send(c, length, seq);
        if (c.sessions.open() == 0) {
            closeUnlessSingle(c);
        }
    }

    /** Ends a session; without single-connection mode its connection closes once the last reply is written. */
    void end(TacacsConnection c, int s) {
        accounting.forget(c, s); // a late commit finds the session gone: stale
        c.sessions.end(s);
        if (c.sessions.open() == 0) {
            closeUnlessSingle(c);
        }
    }

    static void closeUnlessSingle(TacacsConnection c) {
        if (c.single != TacacsConnection.SINGLE_YES) {
            c.closing = true; // RFC 8907 §4.3: one session per connection, closed after it
        }
    }

    /** The flags of a reply on this connection: UNENCRYPTED over TLS, SINGLE_CONNECT once agreed. */
    static int flags(TacacsConnection c) {
        return (c.tls() ? Tacacs.FLAG_UNENCRYPTED : 0)
                | (c.single == TacacsConnection.SINGLE_YES ? Tacacs.FLAG_SINGLE_CONNECT : 0);
    }

    /** Obfuscates a reply written to {@link #replyView} over plain TACACS+, and writes it to the connection. */
    private void send(TacacsConnection c, int length, int seq) throws IOException {
        send(c, replyView, reply, length);
    }

    /** A reply written in clear to {@code view} (over {@code bytes}): obfuscated by its own header, then sent. */
    void send(TacacsConnection c, UnsafeBuffer view, ByteBuffer bytes, int length) throws IOException {
        if (!c.tls()) {
            obfuscation.apply(view, 0, length, devices[c.device].key());
        }
        bytes.clear().limit(length);
        c.send(bytes);
        c.counters.increment(Counter.REPLIES);
    }

    /**
     * The connection whose session a route names, if that session still waits for the workers or the cluster;
     * otherwise {@code null}, counted as stale (answered by the timeout, or closed).
     */
    TacacsConnection waiting(long route) {
        TacacsConnection c = connections.get(TacacsLink.connection(route));
        int s = TacacsLink.session(route);
        if (c == null
                || c.generation != TacacsLink.connectionGeneration(route)
                || s >= c.sessions.capacity()
                || c.sessions.state(s) != TacacsSessions.IN_FLIGHT
                || c.sessions.generation(s) != TacacsLink.sessionGeneration(route)) {
            staleReplies.lazySet(staleReplies.get() + 1); // this thread only: the transport may be gone with it
            return null;
        }
        return c;
    }

    // ---- housekeeping and closing -------------------------------------------------------------------------------

    private void housekeeping() {
        long handshake = config.handshakeTimeout().toNanos();
        long idle = config.idleTimeout().toNanos();
        for (int i = 0; i < connections.capacity(); i++) {
            TacacsConnection c = connections.get(i);
            if (c == null) {
                continue;
            }
            if ((c.device < 0 && now - c.openedAt > handshake) || (idle > 0 && now - c.lastActivity > idle)) {
                c.counters.increment(Counter.TIMED_OUT);
                close(c);
            } else if (c.sessions.open() > 0) {
                expire(c);
            }
        }
    }

    /** Logins the workers did not answer in time get ERROR; those whose user stopped typing end. */
    private void expire(TacacsConnection c) {
        long auth = config.authTimeout().toNanos();
        long session = config.sessionTimeout().toNanos();
        try {
            for (int s = 0; s < c.sessions.capacity(); s++) {
                int state = c.sessions.state(s);
                long waited = now - c.sessions.since(s);
                if (state == TacacsSessions.IN_FLIGHT && waited > auth) {
                    c.counters.increment(Counter.AUTH_TIMEOUTS);
                    sessionError(
                            c,
                            s,
                            c.sessions.sequence(s) + 1,
                            c.sessions.type(s) == Tacacs.TYPE_ACCOUNTING ? NO_COMMIT : NO_ANSWER);
                } else if (state != TacacsSessions.FREE && state != TacacsSessions.IN_FLIGHT && waited > session) {
                    c.counters.increment(Counter.SESSION_TIMEOUTS);
                    end(c, s);
                }
            }
            c.flush();
            closeIfDone(c);
        } catch (IOException e) {
            failed(c, e);
        }
    }

    private void close(TacacsConnection c) {
        if (!connections.close(c.index, c, c.generation, c.device)) {
            return;
        }
        accounting.forget(c); // a late commit finds the connection gone
        c.counters.increment(Counter.CONNECTIONS_CLOSED);
        try {
            c.shut();
        } catch (IOException e) {
            LOG.debug("closing TACACS+ connection from {}: {}", c.remote, e.toString());
        }
    }

    /** Answers from the workers for a session or connection that had gone. */
    long staleReplies() {
        return staleReplies.get();
    }

    long get(boolean tls, Counter counter) {
        return (tls ? tlsCounts : plainCounts).get(counter);
    }

    boolean bound() {
        return bound;
    }

    int openConnections() {
        return connections.open();
    }

    /** The server certificate of TACACS+ over TLS; {@code null} without one. */
    TlsCredentials credentials() {
        return config.credentials();
    }

    /** The accounting commands waiting for their commit; {@code null} without a cluster. */
    TacacsAccountingPending pending() {
        return accounting.pending();
    }

    /** The workers' authorization requests and slots; {@code null} without rules. */
    TacacsAuthorizations authorizations() {
        return authorizations;
    }

    void writeMetrics(PrometheusWriter w, String radiusServer) {
        w.counter("radiusward_server_tacacs_total", "TACACS+ connections and packets by transport and what happened");
        if (tlsServer != null || others.stream().anyMatch(Listener::tls)) {
            tlsCounts.write(w, radiusServer, "transport", "tls");
        }
        if (plainServer != null || others.stream().anyMatch(l -> !l.tls())) {
            plainCounts.write(w, radiusServer, "transport", "plain");
        }
        w.gauge("radiusward_server_tacacs_connections", "Open TACACS+ connections")
                .sample(connections.open(), "server", radiusServer);
        w.counter(
                        "radiusward_server_tacacs_replies_stale_total",
                        "Answers from the workers for a TACACS+ session that had gone: answered by a timeout, or closed")
                .sample(staleReplies.get(), "server", radiusServer);
        if (config.credentials() != null) {
            w.counter(
                    "radiusward_server_tacacs_tls_reloads_total",
                    "Changes of the TACACS+ certificate, key, CA or CRL files: loaded, or failed (previous kept)");
            w.sample(config.credentials().reloads(), "server", radiusServer, "result", "loaded");
            w.sample(config.credentials().reloadFailures(), "server", radiusServer, "result", "failed");
        }
    }

    @Override
    public void onClose() {
        tasks.close();
        for (int i = 0; i < connections.capacity(); i++) {
            TacacsConnection c = connections.get(i);
            if (c != null) {
                close(c);
            }
        }
        try {
            if (tlsServer != null) {
                tlsServer.close();
            }
            if (plainServer != null) {
                plainServer.close();
            }
            for (Listener l : others) {
                l.channel().close();
            }
            if (selector != null) {
                selector.close();
            }
        } catch (IOException e) {
            LOG.warn("closing the TACACS+ sockets: {}", e.toString());
        }
    }

    @Override
    public String roleName() {
        return "tacacs-agent";
    }
}

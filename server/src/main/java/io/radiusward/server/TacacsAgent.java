/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.management.PrometheusWriter;
import io.radiusward.radius.codec.DecodeStatus;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.codec.attributes.Ietf;
import io.radiusward.tacacs.codec.AcctRequest;
import io.radiusward.tacacs.codec.Arguments;
import io.radiusward.tacacs.codec.AuthenContinue;
import io.radiusward.tacacs.codec.AuthenStart;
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
import org.agrona.concurrent.MessageHandler;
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
 * <p>Deciding the three services comes with the next steps of the plan; until then every request is answered with the
 * service's ERROR status, which ends its session.
 */
final class TacacsAgent implements Agent {

    private static final Logger LOG = LogManager.getLogger(TacacsAgent.class);
    private static final long HOUSEKEEPING_INTERVAL_NS = 100_000_000L;
    private static final int REPLY_CAPACITY = 4096;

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
    private static final byte[] USERNAME = "Username: ".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PASSWORD = "Password: ".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NOT_SUPPORTED = "not supported".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_USER = "no user name".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] TOO_LONG = "user name or password too long".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BAD_DATA = "malformed CHAP or MS-CHAP data".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BUSY = "authentication busy".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_ANSWER = "no answer from the identity stores".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_SESSION = "too many sessions on this connection".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NONE = new byte[0];

    /** The ERROR's message for a login with the wrong header minor version (RFC 8907 §5.4.2), shown by the device. */
    private static final byte[] MINOR_VERSION_ONE_NEEDED =
            "PAP, CHAP and MS-CHAP logins need TACACS+ minor version 1 (RFC 8907 section 5.4.2)"
                    .getBytes(StandardCharsets.US_ASCII);

    private static final byte[] MINOR_VERSION_DEFAULT_NEEDED =
            "ASCII logins need TACACS+ minor version 0 (RFC 8907 section 5.4.2)".getBytes(StandardCharsets.US_ASCII);

    private static final byte[] NO_AUTHORIZATION =
            "TACACS+ authorization is not available".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_COMMIT = "no answer from the cluster".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] EXPORT_LAG =
            "accounting paused: a required sink is behind".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NOT_ACTIVE =
            "TACACS+ accounting is not active in the cluster yet".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_ACCOUNTING =
            "TACACS+ accounting is not available".getBytes(StandardCharsets.US_ASCII);

    private final TacacsConfig config;
    private final NasRegistry registry;
    private final UdpAgent.NanoClock clock;
    private final String[] names;
    private final TacacsConfig.Device[] devices;
    private final TacacsVersionWarnings versionWarnings;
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

    private final TacacsPacket header = new TacacsPacket();
    private final AuthenStart start = new AuthenStart();
    private final AuthenContinue authenContinue = new AuthenContinue();
    private final TacacsLink link; // null: authentication not enabled on this RADIUS server
    private final TacacsAuthorizations authorizations; // null: no rules file, authorization answered with ERROR
    private final TacacsClusterLink cluster; // null: accounting answered with ERROR
    private final TacacsAccountingPending pending;
    private final int serverId;
    private final int[] deviceIds;
    private final MessageHandler clusterMessages = this::onCluster;
    private final io.radiusward.protocol.MessageHeaderEncoder sbeHeader =
            new io.radiusward.protocol.MessageHeaderEncoder();
    private final io.radiusward.protocol.MessageHeaderDecoder sbeHeaderDecoder =
            new io.radiusward.protocol.MessageHeaderDecoder();
    private final io.radiusward.protocol.TacacsAccountingEncoder record =
            new io.radiusward.protocol.TacacsAccountingEncoder();
    private final io.radiusward.protocol.TacacsAccountingResultDecoder result =
            new io.radiusward.protocol.TacacsAccountingResultDecoder();
    private final Murmur3 murmur = new Murmur3();
    private final UnsafeBuffer arguments = new UnsafeBuffer(new byte[TacacsAccountingPending.SLOT_SIZE]);
    private final TacacsAccessRequests accessRequests =
            new TacacsAccessRequests(new java.security.SecureRandom().nextLong());
    private final UnsafeBuffer request = new UnsafeBuffer(new byte[RadiusPacket.MAX_LENGTH]);
    private final RadiusPacket answer = new RadiusPacket();
    private final MessageHandler answers = this::onAnswer;
    private final AuthorRequest author = new AuthorRequest();
    private final AcctRequest acct = new AcctRequest();
    private final Obfuscation obfuscation = new Obfuscation();
    private final TacacsEncoder encoder = new TacacsEncoder();
    private final ByteBuffer reply = ByteBuffer.allocate(REPLY_CAPACITY);
    private final UnsafeBuffer replyView = new UnsafeBuffer(reply);

    private ServerSocketChannel tlsServer;
    private ServerSocketChannel plainServer;
    private Selector selector;
    private volatile boolean bound;
    private long now;
    private long nextHousekeeping;

    TacacsAgent(TacacsConfig config, NasRegistry registry, UdpAgent.NanoClock clock) {
        this(config, registry, clock, null, null);
    }

    TacacsAgent(TacacsConfig config, NasRegistry registry, UdpAgent.NanoClock clock, TacacsLink link) {
        this(config, registry, clock, link, null);
    }

    TacacsAgent(
            TacacsConfig config,
            NasRegistry registry,
            UdpAgent.NanoClock clock,
            TacacsLink link,
            TacacsAuthorizations authorizations) {
        this(config, registry, clock, link, authorizations, null, 0);
    }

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
        this.link = link;
        this.authorizations = authorizations;
        this.cluster = cluster;
        this.serverId = serverId;
        this.pending = cluster == null ? null : new TacacsAccountingPending(config.accountingPending());
        this.config = config;
        this.registry = registry;
        this.clock = clock;
        this.names = config.deviceNames().toArray(String[]::new);
        this.deviceIds = new int[names.length];
        for (int i = 0; i < names.length; i++) {
            String name = names[i];
            deviceIds[i] = registry.clients().stream()
                    .filter(n -> n.name().equals(name))
                    .mapToInt(NasClient::id)
                    .findFirst()
                    .orElse(0);
        }
        this.versionWarnings = new TacacsVersionWarnings(names.length);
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

    @Override
    public void onStart() {
        String where = config.host() + ":" + config.tlsPort();
        try {
            selector = Selector.open();
            if (config.tlsPort() >= 0) {
                tlsServer = listen(config.tlsPort());
                LOG.info("listening for TACACS+ over TLS on {}", tlsServer.getLocalAddress());
            }
            if (config.plainPort() >= 0) {
                where = config.host() + ":" + config.plainPort();
                plainServer = listen(config.plainPort());
                LOG.info("listening for plain TACACS+ on {}", plainServer.getLocalAddress());
            }
            bound = true;
        } catch (IOException e) {
            throw new IllegalStateException("cannot bind TACACS+ socket " + where, e);
        }
    }

    private ServerSocketChannel listen(int port) throws IOException {
        ServerSocketChannel s = ServerSocketChannel.open();
        try {
            s.bind(new InetSocketAddress(config.host(), port), 128);
            s.configureBlocking(false);
            s.register(selector, SelectionKey.OP_ACCEPT);
            return s;
        } catch (IOException e) {
            s.close(); // not bound: nothing else would close it
            throw e;
        }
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
        if (link != null) {
            work += link.fromAuth.read(answers, 64);
        }
        if (authorizations != null) {
            work += decided();
        }
        if (cluster != null) {
            work += cluster.fromCluster.read(clusterMessages, 64);
        }
        if (now - nextHousekeeping >= 0) {
            housekeeping();
            nextHousekeeping = now + HOUSEKEEPING_INTERVAL_NS;
        }
        return work;
    }

    /** One ready key: a listener to accept from, or a connection to read and write. */
    private void onKey(SelectionKey key) {
        if (!key.isValid()) {
            return;
        }
        if (key.isAcceptable()) {
            try {
                accept((ServerSocketChannel) key.channel());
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

    private void closeIfDone(TacacsConnection c) {
        if (c.closing && c.drained()) {
            close(c);
        }
    }

    private void failed(TacacsConnection c, IOException e) {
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

    private void accept(ServerSocketChannel listener) throws IOException {
        boolean tls = listener == tlsServer;
        EnumCounters<Counter> counts = tls ? tlsCounts : plainCounts;
        SocketChannel channel;
        while ((channel = listener.accept()) != null) {
            int device = -1;
            if (!tls) { // bound to its device at once: the address must belong to one with a key
                NasClient nas = registry.lookup(((InetSocketAddress) channel.getRemoteAddress()).getAddress());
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

    /** One whole packet of a connection bound to its device: checked, revealed, and answered. */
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
            proceed(c, buffer, session, type, seq);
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
        TacacsStatus body = switch (type) {
            case Tacacs.TYPE_AUTHENTICATION -> start.wrap(buffer, header.bodyOffset(), header.bodyLength());
            case Tacacs.TYPE_AUTHORIZATION -> author.wrap(buffer, header.bodyOffset(), header.bodyLength());
            default -> acct.wrap(buffer, header.bodyOffset(), header.bodyLength());
        };
        if (body != TacacsStatus.OK) {
            c.counters.increment(Counter.MALFORMED);
            throw new IOException("TACACS+ body: " + body);
        }
        if (type == Tacacs.TYPE_AUTHENTICATION && header.minorVersion() != start.expectedMinorVersion()) {
            c.counters.increment(Counter.BAD_VERSION); // RFC 8907 §5.4.2: PAP, CHAP and MS-CHAP use minor version 1
            wrongMinorVersion(c);
            error(
                    c,
                    type,
                    start.expectedMinorVersion() == Tacacs.MINOR_VERSION_ONE
                            ? MINOR_VERSION_ONE_NEEDED
                            : MINOR_VERSION_DEFAULT_NEEDED);
        } else if (type == Tacacs.TYPE_AUTHENTICATION && link != null) {
            login(c, buffer);
        } else if (type == Tacacs.TYPE_AUTHORIZATION && authorizations != null) {
            authorize(c, buffer, offset, length);
        } else if (type == Tacacs.TYPE_ACCOUNTING && cluster != null) {
            account(c, buffer);
        } else {
            error(c, type); // no authentication, rules or cluster for it on this RADIUS server
        }
    }

    /**
     * Says in the log why a login was refused with ERROR for its header minor version, so whoever reads it after a
     * device's failed login finds the reason: every refusal at DEBUG, and a WARN per device at once and then at most
     * once a minute with the count since ({@link TacacsVersionWarnings}). Not per packet on the TACACS+ thread
     * otherwise: a device that keeps sending such logins cannot flood the log.
     */
    private void wrongMinorVersion(TacacsConnection c) {
        int got = header.minorVersion();
        int required = start.expectedMinorVersion();
        String login = loginName(start.authenticationType());
        if (LOG.isDebugEnabled()) {
            LOG.debug(
                    "TACACS+ {} login from device {} ({}) answered with ERROR: header minor version {}, RFC 8907"
                            + " section 5.4.2 requires {}",
                    login,
                    names[c.device],
                    c.remote,
                    got,
                    required);
        }
        int count = versionWarnings.refused(c.device, now);
        if (count > 0) {
            LOG.warn(
                    "TACACS+ device {} ({}) sent a {} login with header minor version {}, but RFC 8907 section 5.4.2"
                            + " requires {} for it: answered with ERROR, so the user cannot log in this way. The"
                            + " device's TACACS+ client does not follow the RFC: update it, or have it use another"
                            + " login method (ASCII uses minor version 0). {} such login(s) since the last warning;"
                            + " at most one warning a minute per device, every one at DEBUG",
                    names[c.device],
                    c.remote,
                    login,
                    got,
                    required,
                    count);
        }
    }

    /** A login type by its RFC 8907 name, for the log. */
    static String loginName(int authenticationType) {
        return switch (authenticationType) {
            case Tacacs.AUTHEN_TYPE_ASCII -> "ASCII";
            case Tacacs.AUTHEN_TYPE_PAP -> "PAP";
            case Tacacs.AUTHEN_TYPE_CHAP -> "CHAP";
            case Tacacs.AUTHEN_TYPE_MSCHAP -> "MS-CHAP";
            case Tacacs.AUTHEN_TYPE_MSCHAPV2 -> "MS-CHAPv2";
            default -> "unknown type";
        };
    }

    // ---- authentication (RFC 8907 §5) ---------------------------------------------------------------------------

    /** An authentication START: PAP, CHAP and MS-CHAP go to the workers; an ASCII login asks for what it lacks. */
    private void login(TacacsConnection c, UnsafeBuffer buffer) throws IOException {
        int sessionId = header.sessionId();
        int minor = header.minorVersion();
        int type = start.authenticationType();
        boolean enable = start.authenticationService() == Tacacs.AUTHEN_SVC_ENABLE;
        byte[] enableUser = enable ? accessRequests.enableUser(start.privilegeLevel()) : null;
        if (start.action() != Tacacs.AUTHEN_LOGIN
                || !(type == Tacacs.AUTHEN_TYPE_ASCII
                        || type == Tacacs.AUTHEN_TYPE_PAP
                        || type == Tacacs.AUTHEN_TYPE_CHAP
                        || type == Tacacs.AUTHEN_TYPE_MSCHAP
                        || type == Tacacs.AUTHEN_TYPE_MSCHAPV2)
                || (enable && enableUser == null)) {
            c.counters.increment(Counter.NOT_SUPPORTED); // RFC 8907 §5.4.2: an option not implemented is a FAIL
            authen(c, sessionId, minor, 2, Tacacs.AUTHEN_STATUS_FAIL, 0, NOT_SUPPORTED);
            closeUnlessSingle(c);
            return;
        }
        int s = c.sessions.start(sessionId, Tacacs.TYPE_AUTHENTICATION, minor, start.privilegeLevel(), enable, now);
        if (s < 0) {
            c.counters.increment(Counter.SESSIONS_REFUSED);
            authen(c, sessionId, minor, 2, Tacacs.AUTHEN_STATUS_ERROR, 0, NO_SESSION);
            return;
        }
        TacacsSessions table = c.sessions;
        if (enable) { // the credential is the level's, whoever is logged in
            System.arraycopy(enableUser, 0, table.user[s], 0, enableUser.length);
            table.userLength[s] = enableUser.length;
        } else {
            table.userLength[s] = TacacsSessions.copy(buffer, start.userOffset(), start.userLength(), table.user[s]);
        }
        table.portLength[s] = TacacsSessions.copy(buffer, start.portOffset(), start.portLength(), table.port[s]);
        table.remoteLength[s] =
                TacacsSessions.copy(buffer, start.remoteAddressOffset(), start.remoteAddressLength(), table.remote[s]);
        if (type != Tacacs.AUTHEN_TYPE_ASCII) {
            submit(c, s, type, buffer, start.dataOffset(), start.dataLength(), 1);
        } else if (table.userLength[s] == 0) {
            prompt(c, s, TacacsSessions.AWAIT_USER, Tacacs.AUTHEN_STATUS_GETUSER, 0, USERNAME, 2);
        } else {
            prompt(
                    c,
                    s,
                    TacacsSessions.AWAIT_PASS,
                    Tacacs.AUTHEN_STATUS_GETPASS,
                    Tacacs.REPLY_FLAG_NOECHO,
                    PASSWORD,
                    2);
        }
    }

    /** A packet of a session that has started: the CONTINUE it asked for, with a user name or a password. */
    private void proceed(TacacsConnection c, UnsafeBuffer buffer, int s, int type, int seq) throws IOException {
        TacacsSessions table = c.sessions;
        int state = table.state(s);
        if (type != table.type(s) || state == TacacsSessions.IN_FLIGHT || seq != table.sequence(s) + 1) {
            c.counters.increment(Counter.BAD_SEQUENCE);
            sessionError(c, s, seq + 1, NONE);
            return;
        }
        if (authenContinue.wrap(buffer, header.bodyOffset(), header.bodyLength()) != TacacsStatus.OK) {
            c.counters.increment(Counter.MALFORMED);
            throw new IOException("TACACS+ CONTINUE malformed");
        }
        if (authenContinue.abort()) { // RFC 8907 §5.4.3: the device ends the session
            c.counters.increment(Counter.ABORTED);
            end(c, s);
            return;
        }
        int at = authenContinue.userMessageOffset();
        int length = authenContinue.userMessageLength();
        if (state == TacacsSessions.AWAIT_USER) {
            if (length == 0 || length > 255) {
                c.counters.increment(Counter.FAILED);
                finish(c, s, seq + 1, Tacacs.AUTHEN_STATUS_FAIL, length == 0 ? NO_USER : TOO_LONG);
                return;
            }
            table.userLength[s] = TacacsSessions.copy(buffer, at, length, table.user[s]);
            prompt(
                    c,
                    s,
                    TacacsSessions.AWAIT_PASS,
                    Tacacs.AUTHEN_STATUS_GETPASS,
                    Tacacs.REPLY_FLAG_NOECHO,
                    PASSWORD,
                    seq + 1);
            return;
        }
        submit(c, s, Tacacs.AUTHEN_TYPE_ASCII, buffer, at, length, seq);
    }

    /** The login as an Access-Request to the workers; answered when their decision comes back ({@link #onAnswer}). */
    private void submit(TacacsConnection c, int s, int type, UnsafeBuffer data, int offset, int length, int seq)
            throws IOException {
        TacacsSessions table = c.sessions;
        NasClient nas = link.clients[c.device];
        if (nas == null) { // a device whose NAS entry has gone
            c.counters.increment(Counter.NAS_REFUSED);
            finish(c, s, seq + 1, Tacacs.AUTHEN_STATUS_ERROR, NONE);
            return;
        }
        int written = accessRequests.write(
                request,
                s,
                nas.secret(),
                table.enable(s),
                table.user[s],
                table.userLength[s],
                type,
                data,
                offset,
                length,
                table.port[s],
                table.portLength[s],
                table.remote[s],
                table.remoteLength[s]);
        if (written < 0) {
            c.counters.increment(Counter.FAILED);
            finish(
                    c,
                    s,
                    seq + 1,
                    Tacacs.AUTHEN_STATUS_FAIL,
                    written == TacacsAccessRequests.TOO_LONG
                            ? (table.userLength[s] == 0 ? NO_USER : TOO_LONG)
                            : BAD_DATA);
            return;
        }
        long route = TacacsLink.route(c.index, c.generation, s, table.generation(s));
        if (!RadsecLink.request(link.toAuth, route, c.device, request, 0, written)) {
            c.counters.increment(Counter.AUTH_BUSY);
            finish(c, s, seq + 1, Tacacs.AUTHEN_STATUS_ERROR, BUSY);
            return;
        }
        request.setMemory(0, written, (byte) 0); // the password is in it, encrypted or as CHAP data
        table.waitFor(s, TacacsSessions.IN_FLIGHT, seq, now);
        c.counters.increment(Counter.LOGINS);
    }

    /** The workers' decision on a login: Access-Accept is PASS, anything else FAIL, with its Reply-Message. */
    private void onAnswer(int msgTypeId, org.agrona.DirectBuffer buffer, int index, int length) {
        long route = buffer.getLong(index);
        TacacsConnection c = waiting(route);
        if (c == null) {
            return;
        }
        int s = TacacsLink.session(route);
        boolean accepted = (buffer.getByte(index + 8) & 0xFF) == RadiusCode.ACCESS_ACCEPT;
        c.counters.increment(accepted ? Counter.PASSED : Counter.FAILED);
        int messageOffset = 0;
        int messageLength = 0;
        if (answer.wrap(buffer, index + 8, length - 8) == DecodeStatus.OK) {
            int at = answer.findAttribute(Ietf.REPLY_MESSAGE);
            if (at >= 0) {
                messageOffset = answer.valueOffset(at);
                messageLength = answer.valueLength(at);
            }
        }
        try {
            int seq = c.sessions.sequence(s) + 1;
            int status = accepted ? Tacacs.AUTHEN_STATUS_PASS : Tacacs.AUTHEN_STATUS_FAIL;
            encoder.header(c.sessions.minorVersion(s), seq, flags(c), c.sessions.id(s));
            send(c, encoder.authenReply(replyView, 0, status, 0, buffer, messageOffset, messageLength), seq);
            end(c, s);
            c.flush();
            closeIfDone(c);
        } catch (IOException e) {
            failed(c, e);
        }
    }

    /** A GETUSER or GETPASS prompt; the session waits for the CONTINUE with the answer. */
    private void prompt(TacacsConnection c, int s, int waitFor, int status, int replyFlags, byte[] text, int seq)
            throws IOException {
        c.counters.increment(Counter.PROMPTS);
        authen(c, c.sessions.id(s), c.sessions.minorVersion(s), seq, status, replyFlags, text);
        c.sessions.waitFor(s, waitFor, seq, now);
    }

    /** The last REPLY of a session, which ends it. */
    private void finish(TacacsConnection c, int s, int seq, int status, byte[] message) throws IOException {
        authen(c, c.sessions.id(s), c.sessions.minorVersion(s), seq, status, 0, message);
        end(c, s);
    }

    /** Ends a session; without single-connection mode its connection closes once the last reply is written. */
    private void end(TacacsConnection c, int s) {
        int slot = c.sessions.pending(s);
        if (slot >= 0) {
            pending.release(slot); // a late commit finds the session gone: stale
            c.sessions.pending(s, -1);
        }
        c.sessions.end(s);
        if (c.sessions.open() == 0) {
            closeUnlessSingle(c);
        }
    }

    private static void closeUnlessSingle(TacacsConnection c) {
        if (c.single != TacacsConnection.SINGLE_YES) {
            c.closing = true; // RFC 8907 §4.3: one session per connection, closed after it
        }
    }

    private void authen(TacacsConnection c, int sessionId, int minor, int seq, int status, int replyFlags, byte[] text)
            throws IOException {
        encoder.header(minor, seq, flags(c), sessionId);
        send(c, encoder.authenReply(replyView, 0, status, replyFlags, text, null), seq);
    }

    private static int flags(TacacsConnection c) {
        return (c.tls() ? Tacacs.FLAG_UNENCRYPTED : 0)
                | (c.single == TacacsConnection.SINGLE_YES ? Tacacs.FLAG_SINGLE_CONNECT : 0);
    }

    /** Obfuscates a reply written to {@link #replyView} over plain TACACS+, and writes it to the connection. */
    private void send(TacacsConnection c, int length, int seq) throws IOException {
        send(c, replyView, reply, length);
    }

    /** A reply written in clear to {@code view} (over {@code bytes}): obfuscated by its own header, then sent. */
    private void send(TacacsConnection c, UnsafeBuffer view, ByteBuffer bytes, int length) throws IOException {
        if (!c.tls()) {
            obfuscation.apply(
                    view,
                    Tacacs.HEADER_LENGTH,
                    length - Tacacs.HEADER_LENGTH,
                    view.getInt(4, java.nio.ByteOrder.BIG_ENDIAN),
                    view.getByte(0) & 0xFF,
                    view.getByte(2) & 0xFF,
                    devices[c.device].key());
        }
        bytes.clear().limit(length);
        c.send(bytes);
        c.counters.increment(Counter.REPLIES);
    }

    /**
     * The connection whose session a route names, if that session still waits for the workers; otherwise {@code null},
     * counted as stale (answered by the timeout, or closed).
     */
    private TacacsConnection waiting(long route) {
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

    // ---- authorization (RFC 8907 §6) ----------------------------------------------------------------------------

    /** An authorization REQUEST to the workers, as it arrived; answered when they have decided ({@link #decided}). */
    private void authorize(TacacsConnection c, UnsafeBuffer buffer, int offset, int length) throws IOException {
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

    /** The session's last answer, an ERROR of its own service, which ends it. */
    private void sessionError(TacacsConnection c, int s, int seq, byte[] message) throws IOException {
        int type = c.sessions.type(s);
        if (type == Tacacs.TYPE_AUTHENTICATION) {
            finish(c, s, seq, Tacacs.AUTHEN_STATUS_ERROR, message);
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

    // ---- accounting (RFC 8907 §7) -------------------------------------------------------------------------------

    /**
     * An accounting REQUEST as a {@code TacacsAccounting} command to the cluster, answered when it is committed
     * ({@link #onCluster}): the ACK boundary of RADIUS accounting holds for TACACS+ too. The record key, which
     * deduplicates a retransmission, is a hash of the whole revealed body (the record type, user, port, remote address
     * and arguments) told apart by the device; the session id is left out, since a device sends a record again in a
     * new session.
     */
    private void account(TacacsConnection c, UnsafeBuffer buffer) throws IOException {
        int s = c.sessions.start(
                header.sessionId(), Tacacs.TYPE_ACCOUNTING, header.minorVersion(), acct.privilegeLevel(), false, now);
        if (s < 0) {
            c.counters.increment(Counter.SESSIONS_REFUSED);
            error(c, Tacacs.TYPE_ACCOUNTING);
            return;
        }
        int slot = pending.allocate();
        if (slot < 0) {
            c.counters.increment(Counter.AUTH_BUSY);
            end(c, s);
            error(c, Tacacs.TYPE_ACCOUNTING);
            return;
        }
        int length = encodeRecord(c, s, buffer, slot);
        if (length < 0) {
            c.counters.increment(Counter.RECORD_TOO_LONG);
            pending.release(slot);
            end(c, s);
            error(c, Tacacs.TYPE_ACCOUNTING);
            return;
        }
        pending.length[slot] = length;
        if (!cluster.toCluster.write(
                TacacsClusterLink.COMMAND_MSG, pending.commands, TacacsAccountingPending.offset(slot), length)) {
            c.counters.increment(Counter.AUTH_BUSY);
            pending.release(slot);
            end(c, s);
            error(c, Tacacs.TYPE_ACCOUNTING);
            return;
        }
        c.sessions.pending(s, slot);
        c.sessions.waitFor(s, TacacsSessions.IN_FLIGHT, header.sequenceNumber(), now);
    }

    /** The command of the record {@link #acct} holds, into a pending slot; its length, or -1 when it does not fit. */
    private int encodeRecord(TacacsConnection c, int s, UnsafeBuffer buffer, int slot) {
        Arguments args = acct.arguments();
        int argumentBytes = 0;
        for (int i = 0; i < args.count(); i++) {
            argumentBytes += 1 + args.length(i);
        }
        int fixed = io.radiusward.protocol.MessageHeaderEncoder.ENCODED_LENGTH
                + io.radiusward.protocol.TacacsAccountingEncoder.BLOCK_LENGTH
                + 4 * 4; // the length of each var data field
        if (fixed + acct.userLength() + acct.portLength() + acct.remoteAddressLength() + argumentBytes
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
        int device = deviceIds[c.device];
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
        return io.radiusward.protocol.MessageHeaderEncoder.ENCODED_LENGTH + record.encodedLength();
    }

    /** Tells a TACACS+ record key from a RADIUS exact key in the cluster's exact-key window. */
    private static final long RECORD_KEY_TAG = 0x7AC0_5EED_0000_0001L;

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
        TacacsConnection c = waiting(route);
        if (c == null) {
            return; // answered by its timeout already, or closed
        }
        int s = TacacsLink.session(route);
        io.radiusward.protocol.TacacsAccountingOutcome outcome = result.outcome();
        boolean recorded = outcome == io.radiusward.protocol.TacacsAccountingOutcome.APPLIED
                || outcome == io.radiusward.protocol.TacacsAccountingOutcome.DUPLICATE;
        c.counters.increment(
                switch (outcome) {
                    case APPLIED -> Counter.ACCOUNTED;
                    case DUPLICATE -> Counter.ACCOUNTING_DUPLICATES;
                    case EXPORT_LAG -> Counter.ACCOUNTING_EXPORT_LAG;
                    default -> Counter.ACCOUNTING_UNSUPPORTED;
                });
        try {
            int seq = c.sessions.sequence(s) + 1;
            encoder.header(c.sessions.minorVersion(s), seq, flags(c), c.sessions.id(s));
            send(
                    c,
                    encoder.acctReply(
                            replyView,
                            0,
                            recorded ? Tacacs.ACCT_STATUS_SUCCESS : Tacacs.ACCT_STATUS_ERROR,
                            recorded
                                    ? null
                                    : outcome == io.radiusward.protocol.TacacsAccountingOutcome.EXPORT_LAG
                                            ? EXPORT_LAG
                                            : NOT_ACTIVE,
                            null),
                    seq);
            end(c, s);
            c.flush();
            closeIfDone(c);
        } catch (IOException e) {
            failed(c, e);
        }
    }

    /** The accounting commands waiting for their commit; {@code null} without a cluster. */
    TacacsAccountingPending pending() {
        return pending;
    }

    /** The workers' authorization requests and slots; {@code null} without rules. */
    TacacsAuthorizations authorizations() {
        return authorizations;
    }

    /** Answers the packet {@link #header} holds with its service's ERROR status, which ends the session. */
    private void error(TacacsConnection c, int type) throws IOException {
        error(c, type, NO_AUTHENTICATION);
    }

    /** ERROR; {@code authenticationMessage} is the server message of an authentication REPLY. */
    private void error(TacacsConnection c, int type, byte[] authenticationMessage) throws IOException {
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
        for (int s = 0; pending != null && s < c.sessions.capacity(); s++) {
            int slot = c.sessions.pending(s);
            if (slot >= 0) {
                pending.release(slot); // a late commit finds the connection gone
                c.sessions.pending(s, -1);
            }
        }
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

    void writeMetrics(PrometheusWriter w, String radiusServer) {
        w.counter("radiusward_server_tacacs_total", "TACACS+ connections and packets by transport and what happened");
        if (tlsServer != null) {
            tlsCounts.write(w, radiusServer, "transport", "tls");
        }
        if (plainServer != null) {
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

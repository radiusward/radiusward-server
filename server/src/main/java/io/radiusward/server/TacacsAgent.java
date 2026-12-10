/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.management.PrometheusWriter;
import io.radiusward.tacacs.codec.AcctRequest;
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
        /** An authentication START with the wrong minor version for its type (RFC 8907 §5.4.2). */
        BAD_VERSION,
        REPLIES,
        TIMED_OUT,
        CONNECTIONS_CLOSED
    }

    private static final byte[] NO_AUTHENTICATION =
            "TACACS+ authentication is not available".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_AUTHORIZATION =
            "TACACS+ authorization is not available".getBytes(StandardCharsets.US_ASCII);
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
    private final TacacsConnection.Handshakes handshakes = this::established;
    private final TacacsConnection.Packets packets = this::packet;
    private final java.util.function.Consumer<SelectionKey> keyHandler = this::onKey;

    private final TacacsPacket header = new TacacsPacket();
    private final AuthenStart start = new AuthenStart();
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
        this.config = config;
        this.registry = registry;
        this.clock = clock;
        this.names = config.devices().keySet().stream().sorted().toArray(String[]::new);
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
        if (seq != 1) { // no session lives past its first packet yet: anything else is out of sequence
            c.counters.increment(Counter.BAD_SEQUENCE);
            if (seq == 255) {
                throw new IOException("TACACS+ sequence number 255 leaves no room for a reply");
            }
            error(c, type);
            return;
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
            c.counters.increment(Counter.BAD_VERSION);
        }
        error(c, type);
    }

    /** Answers the packet {@link #header} holds with its service's ERROR status, which ends the session. */
    private void error(TacacsConnection c, int type) throws IOException {
        int seq = header.sequenceNumber() + 1;
        int flags = (c.tls() ? Tacacs.FLAG_UNENCRYPTED : 0)
                | (c.single == TacacsConnection.SINGLE_YES ? Tacacs.FLAG_SINGLE_CONNECT : 0);
        encoder.header(header.minorVersion(), seq, flags, header.sessionId());
        int length = switch (type) {
            case Tacacs.TYPE_AUTHENTICATION ->
                encoder.authenReply(replyView, 0, Tacacs.AUTHEN_STATUS_ERROR, 0, NO_AUTHENTICATION, null);
            case Tacacs.TYPE_AUTHORIZATION ->
                encoder.authorResponse(replyView, 0, Tacacs.AUTHOR_STATUS_ERROR, null, 0, NO_AUTHORIZATION, null);
            default -> encoder.acctReply(replyView, 0, Tacacs.ACCT_STATUS_ERROR, NO_ACCOUNTING, null);
        };
        if (!c.tls()) {
            obfuscation.apply(
                    replyView,
                    Tacacs.HEADER_LENGTH,
                    length - Tacacs.HEADER_LENGTH,
                    header.sessionId(),
                    header.version(),
                    seq,
                    devices[c.device].key());
        }
        reply.clear().limit(length);
        c.send(reply);
        c.counters.increment(Counter.REPLIES);
        if (c.single != TacacsConnection.SINGLE_YES) {
            c.closing = true; // RFC 8907 §4.3: one session per connection, closed after it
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
            }
        }
    }

    private void close(TacacsConnection c) {
        if (!connections.close(c.index, c, c.generation, c.device)) {
            return;
        }
        c.counters.increment(Counter.CONNECTIONS_CLOSED);
        try {
            c.shut();
        } catch (IOException e) {
            LOG.debug("closing TACACS+ connection from {}: {}", c.remote, e.toString());
        }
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

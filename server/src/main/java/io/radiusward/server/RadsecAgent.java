/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.management.PrometheusWriter;
import io.radiusward.radius.codec.RadiusPacket;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.List;
import java.util.Map;
import javax.net.ssl.SSLEngine;
import org.agrona.DirectBuffer;
import org.agrona.concurrent.Agent;
import org.agrona.concurrent.MessageHandler;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * RadSec, RADIUS over TLS over TCP (RFC 6614, RFC 6613, ADR 0034), on one thread: a non-blocking selector, the JDK's
 * {@link SSLEngine} per connection, client certificates required. After the handshake the connection is bound to the
 * NAS entry of its source address, which must allow RadSec (and, if configured, be named in the certificate). Each
 * RADIUS packet read from it goes through the {@link RadsecLink} to the agent that decides it — Access-Requests to
 * the {@link AuthAgent}, Accounting-Requests to the {@link UdpAgent}, Status-Server to the first of them — and their
 * replies come back here to be written to the connection they came from. Never blocks: a full ring drops the packet,
 * a peer that does not read its replies is disconnected, a malformed packet closes the connection (RFC 6613 §2.6.4).
 *
 * <p>RADIUS over DTLS 1.2 (RFC 7360, ADR 0038) on a UDP socket of the same selector: {@link DtlsServer}, whose
 * associations take the route slots after the TCP connections. What both transports do alike once a peer is connected
 * (its NAS entry, forwarding its packets) is {@link RadsecPeers}.
 *
 * <p>RADIUS over plain TCP (RFC 6613, ADR 0045) on two more listeners of the same selector, authentication and
 * accounting: connections without TLS, bound to the NAS entry of their address when accepted (it must allow TCP),
 * signed with the entry's own secret; a packet of the other port's kind is discarded.
 */
final class RadsecAgent implements Agent {

    private static final Logger LOG = LogManager.getLogger(RadsecAgent.class);
    private static final long HOUSEKEEPING_INTERVAL_NS = 100_000_000L;

    enum Counter {
        CONNECTIONS_ACCEPTED,
        CONNECTIONS_REFUSED,
        HANDSHAKES_FAILED,
        HANDSHAKES_RESUMED,
        NAS_REFUSED,
        REQUESTS,
        MALFORMED,
        NOT_HANDLED,
        COA_SENT,
        COA_NO_CONNECTION,
        COA_ANSWERS,
        DROPPED,
        REPLIES,
        REPLIES_STALE,
        CONNECTIONS_CLOSED,
        TIMED_OUT,
        /** DTLS: a handshake flight sent again after its retransmission timer. */
        RETRANSMISSIONS,
        /** DTLS: a datagram from an address without an association that is no ClientHello. */
        NOT_ASSOCIATED,
        /** DTLS: an established association replaced by a new ClientHello from its address. */
        RESTARTED,
        /** A handshake dropped because every handshake thread was busy and their queue full. */
        HANDSHAKE_POOL_FULL,
        /** A RADIUS server agent was full: the connection stopped reading until it had room again (TCP held the NAS). */
        PAUSED
    }

    private final RadsecConfig config;
    private final HandshakeTasks tasks;
    /** Connections waiting for room in a deciding agent's ring, offered their packet again on every duty cycle. */
    private final java.util.ArrayList<StreamConnection> paused = new java.util.ArrayList<>();

    private final NasRegistry registry;
    private final RadsecLink link;
    private final Map<String, Integer> clientIndex;
    private final Map<String, Integer> tcpIndex;
    private final boolean auth;
    private final UdpAgent.NanoClock clock;
    private final List<NasClient> certificateOnly;
    private final PeerSlots<StreamConnection> connections;
    private final EnumCounters<Counter> counts = new EnumCounters<>(Counter.class);
    private final EnumCounters<Counter> tcpCounts = new EnumCounters<>(Counter.class);
    private final MessageHandler replyHandler = this::onReply;
    private final MessageHandler coaHandler = this::onCoa;
    private final java.util.function.Consumer<SelectionKey> keyHandler = this::onKey;
    private final StreamConnection.Handshakes handshakes = this::established;
    private final ByteBuffer reply = ByteBuffer.allocate(RadiusPacket.MAX_LENGTH);

    /**
     * A listener: RadSec ({@code kind} 0) or plain TCP ({@link #AUTH_PORT}, {@link #ACCOUNTING_PORT}) of a virtual
     * server, attached to its key.
     */
    private record Listener(int virtualServer, int kind, ServerSocketChannel channel) {}

    private ServerSocketChannel server;
    private ServerSocketChannel tcpAuth;
    private ServerSocketChannel tcpAccounting;
    /** The listeners of virtual servers other than {@code default} (ADR 0074, V5b), opened at start. */
    private final List<Listener> others = new java.util.ArrayList<>();

    private VirtualServers virtualServers = VirtualServers.only("0.0.0.0", 0, -1);
    private final RadsecPeers peers;
    private final DtlsServer dtls; // null without DTLS
    private Selector selector;
    private volatile boolean bound;
    private long now;
    private long nextHousekeeping;

    /**
     * @param clientIndex the index in {@link RadsecLink#clients} of each NAS entry allowed over RadSec, by name
     * @param dtlsIndex the same for the NAS entries allowed over DTLS
     * @param auth whether Access-Requests are answered (otherwise only accounting)
     */
    RadsecAgent(
            RadsecConfig config,
            NasRegistry registry,
            RadsecLink link,
            Map<String, Integer> clientIndex,
            Map<String, Integer> dtlsIndex,
            Map<String, Integer> tcpIndex,
            boolean auth,
            UdpAgent.NanoClock clock) {
        this.config = config;
        this.registry = registry;
        this.link = link;
        this.clientIndex = Map.copyOf(clientIndex);
        this.tcpIndex = Map.copyOf(tcpIndex);
        this.auth = auth;
        this.clock = clock;
        this.certificateOnly = PeerSlots.certificateOnly(registry, config.clients());
        var connectedNas = new java.util.concurrent.atomic.AtomicIntegerArray(Math.max(1, link.clients.length));
        this.connections = new PeerSlots<>(config.connections(), connectedNas);
        this.peers = new RadsecPeers(registry, link, auth);
        this.tasks = new HandshakeTasks(
                config.handshakeThreads(), config.connections() + config.dtls().associations());
        this.dtls = config.dtls().enabled()
                ? new DtlsServer(config, registry, peers, dtlsIndex, connectedNas, config.connections(), tasks)
                : null;
    }

    /** One TLS connection; its buffers are the engine's sizes, the plaintext one holds a packet more. */
    static final int AUTH_PORT = 1;

    static final int ACCOUNTING_PORT = 2;

    /** The virtual servers whose RadSec and TCP listeners it opens besides {@code default}'s; before it starts. */
    void virtualServers(VirtualServers servers) {
        this.virtualServers = servers;
        if (dtls != null) {
            dtls.virtualServers(servers); // their DTLS sockets (V5c)
        }
    }

    private ServerSocketChannel listen(String host, int port, int virtualServer, int kind) throws IOException {
        ServerSocketChannel channel = ServerSocketChannel.open();
        try {
            channel.bind(new InetSocketAddress(host, port), 128);
            channel.configureBlocking(false);
            channel.register(selector, SelectionKey.OP_ACCEPT, new Listener(virtualServer, kind, channel));
        } catch (IOException | RuntimeException e) {
            channel.close();
            throw e;
        }
        if (virtualServer > 0) {
            others.add(new Listener(virtualServer, kind, channel));
        }
        return channel;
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
        String where = config.host() + ":" + config.port();
        try {
            selector = Selector.open();
            if (config.tcp()) {
                server = listen(config.host(), config.port(), 0, 0);
                LOG.info("listening for RadSec on {}", server.getLocalAddress());
            }
            if (config.plain().enabled()) {
                where = config.host() + ":" + config.plain().authPort() + "/tcp";
                tcpAuth = listen(config.host(), config.plain().authPort(), 0, AUTH_PORT);
                where = config.host() + ":" + config.plain().accountingPort() + "/tcp";
                tcpAccounting = listen(config.host(), config.plain().accountingPort(), 0, ACCOUNTING_PORT);
                LOG.info(
                        "listening for RADIUS over TCP on {} (authentication) and {} (accounting)",
                        tcpAuth.getLocalAddress(),
                        tcpAccounting.getLocalAddress());
            }
            if (dtls != null) {
                where = config.host() + ":" + config.dtls().port() + "/udp";
                dtls.open(selector);
            }
            for (VirtualServers.VirtualServer v : virtualServers.all()) {
                String prefix = "virtual-server." + v.name() + ".";
                if (v.index() > 0 && v.radsecPort() >= 0) {
                    where = v.host() + ":" + v.radsecPort() + " (" + prefix + "radsec.port)";
                    LOG.info(
                            "listening for RadSec of virtual server {} on {}",
                            v.name(),
                            listen(v.host(), v.radsecPort(), v.index(), 0).getLocalAddress());
                }
                if (v.index() > 0 && v.tcpAuthPort() >= 0) {
                    where = v.host() + ":" + v.tcpAuthPort() + "/tcp (" + prefix + "tcp.auth.port)";
                    ServerSocketChannel a = listen(v.host(), v.tcpAuthPort(), v.index(), AUTH_PORT);
                    where = v.host() + ":" + v.tcpAccountingPort() + "/tcp (" + prefix + "tcp.accounting.port)";
                    ServerSocketChannel b = listen(v.host(), v.tcpAccountingPort(), v.index(), ACCOUNTING_PORT);
                    LOG.info(
                            "listening for RADIUS over TCP of virtual server {} on {} (authentication) and {}"
                                    + " (accounting)",
                            v.name(),
                            a.getLocalAddress(),
                            b.getLocalAddress());
                }
            }
            bound = true;
        } catch (IOException e) {
            throw new IllegalStateException("cannot bind RadSec socket " + where, e);
        }
    }

    /** Port actually bound (useful when configured as 0); -1 without the TCP listener. */
    int localPort() {
        try {
            return server == null ? -1 : ((InetSocketAddress) server.getLocalAddress()).getPort();
        } catch (IOException e) {
            return -1;
        }
    }

    /** The plain TCP authentication ({@code true}) or accounting port actually bound; -1 without plain TCP. */
    int localTcpPort(boolean authentication) {
        ServerSocketChannel s = authentication ? tcpAuth : tcpAccounting;
        try {
            return s == null ? -1 : ((InetSocketAddress) s.getLocalAddress()).getPort();
        } catch (IOException e) {
            return -1;
        }
    }

    /**
     * The RadSec ({@code kind} 0) or plain TCP ({@link #AUTH_PORT}, {@link #ACCOUNTING_PORT}) port virtual server
     * {@code virtualServer} listens on; -1 for none.
     */
    int localPort(int virtualServer, int kind) {
        if (kind < 0) {
            return virtualServer == 0 ? localDtlsPort() : localDtlsPort(virtualServer);
        }
        if (virtualServer == 0) {
            return kind == 0 ? localPort() : localTcpPort(kind == AUTH_PORT);
        }
        for (Listener l : others) {
            if (l.virtualServer() == virtualServer && l.kind() == kind) {
                try {
                    return ((InetSocketAddress) l.channel().getLocalAddress()).getPort();
                } catch (IOException e) {
                    return -1;
                }
            }
        }
        return -1;
    }

    /** The DTLS port of virtual server {@code virtualServer} actually bound; -1 for none (V5c). */
    int localDtlsPort(int virtualServer) {
        return dtls == null ? -1 : dtls.localPort(virtualServer);
    }

    /** DTLS port actually bound; -1 without DTLS. */
    int localDtlsPort() {
        return dtls == null ? -1 : dtls.localPort();
    }

    @Override
    public int doWork() throws IOException {
        now = clock.nanoTime();
        int work = 0;
        work += selector.selectNow(keyHandler); // without the selected-key set's iterator: no allocation
        work += resumeHandshakes();
        work += resumePaused();
        if (auth) {
            work += link.fromAuth.read(replyHandler, 64);
        }
        work += link.fromAccounting.read(replyHandler, 64);
        work += link.toNas.read(coaHandler, 64);
        if (now - nextHousekeeping >= 0) {
            housekeeping();
            nextHousekeeping = now + HOUSEKEEPING_INTERVAL_NS;
        }
        return work;
    }

    /** One ready key: a listener to accept from, the DTLS socket, or a connection to read and write. */
    private void onKey(SelectionKey key) {
        if (!key.isValid()) {
            return;
        }
        try {
            if (key.isAcceptable() && key.attachment() instanceof Listener l) {
                if (l.kind() == 0) {
                    accept(l);
                } else {
                    acceptPlain(l);
                }
            } else if (key.attachment() instanceof DtlsServer.Socket s) {
                dtls.receive(s, now);
            }
        } catch (IOException e) {
            LOG.warn("RadSec listener: {}", e.toString());
        }
        if (key.attachment() instanceof StreamConnection c) {
            try {
                if (key.isReadable() && !c.read(now)) {
                    close(c);
                    return;
                }
                watch(c);
                if (key.isValid() && key.isWritable()) {
                    c.flush();
                }
            } catch (IOException e) {
                failed(c, e);
            }
        }
    }

    private void failed(StreamConnection c, IOException e) {
        if (c.nas < 0 && !(e instanceof RadsecPeers.Refused)) {
            increment(Counter.HANDSHAKES_FAILED);
            LOG.debug("RadSec handshake with {} failed: {}", c.remote, e.getMessage());
        }
        close(c);
    }

    /** Connections and DTLS associations whose handshake tasks are done, driven on from where they waited. */
    private int resumeHandshakes() {
        int work = 0;
        Object waiting;
        while ((waiting = tasks.poll()) != null) {
            work++;
            if (waiting instanceof StreamConnection c) {
                if (!connections.holds(c.index, c)) {
                    continue; // closed meanwhile: timed out, or the agent closing
                }
                try {
                    if (!c.resume(now)) {
                        close(c);
                    } else {
                        watch(c);
                    }
                } catch (IOException e) {
                    failed(c, e);
                }
            } else if (dtls != null) {
                dtls.resume(waiting, now);
            }
        }
        return work;
    }

    private void watch(StreamConnection c) {
        if (c.paused && !c.listed) {
            c.listed = true;
            paused.add(c);
        }
    }

    /** Paused connections whose deciding agent has room again: their packets handed over, their sockets read again. */
    private int resumePaused() {
        int work = 0;
        for (int i = paused.size() - 1; i >= 0; i--) {
            StreamConnection c = paused.get(i);
            boolean done;
            if (!connections.holds(c.index, c)) {
                done = true; // closed meanwhile
            } else {
                try {
                    if (!c.resumeDispatch(now)) {
                        close(c);
                    }
                } catch (IOException e) {
                    failed(c, e);
                }
                done = !c.paused || !connections.holds(c.index, c);
            }
            if (done) {
                c.listed = false;
                paused.remove(i);
                work++;
            }
        }
        return work;
    }

    /** Handshakes whose tasks are queued or running on the handshake threads. */
    int handshakesWaiting() {
        return tasks.running();
    }

    private void accept(Listener listener) throws IOException {
        SocketChannel channel;
        while ((channel = listener.channel().accept()) != null) {
            int index = connections.free();
            if (index < 0) {
                increment(Counter.CONNECTIONS_REFUSED);
                channel.close();
                continue;
            }
            channel.configureBlocking(false);
            channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
            channel.setOption(StandardSocketOptions.SO_KEEPALIVE, true);
            SSLEngine engine = config.credentials().current().createSSLEngine();
            engine.setUseClientMode(false);
            engine.setNeedClientAuth(true);
            engine.setEnabledProtocols(config.versions().toArray(String[]::new));
            StreamConnection c = new StreamConnection(
                    index, connections.generation(index), channel, engine, now, 0, counts, peers, handshakes, tasks);
            c.virtualServer = listener.virtualServer();
            engine.beginHandshake();
            c.key = channel.register(selector, SelectionKey.OP_READ, c);
            connections.open(index, c);
            increment(Counter.CONNECTIONS_ACCEPTED);
        }
    }

    /** A plain TCP connection: bound to the NAS entry of its address at once, which must allow TCP. */
    private void acceptPlain(Listener listener) throws IOException {
        int port = listener.kind();
        SocketChannel channel;
        while ((channel = listener.channel().accept()) != null) {
            InetSocketAddress remote = (InetSocketAddress) channel.getRemoteAddress();
            NasClient nas = registry.lookup(listener.virtualServer(), remote.getAddress()); // its listener's only
            Integer nasIndex = nas == null ? null : tcpIndex.get(nas.name());
            int index = connections.free();
            if (nasIndex == null || index < 0) {
                tcpCounts.increment(nasIndex == null ? Counter.NAS_REFUSED : Counter.CONNECTIONS_REFUSED);
                channel.close();
                continue;
            }
            channel.configureBlocking(false);
            channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
            channel.setOption(StandardSocketOptions.SO_KEEPALIVE, true);
            StreamConnection c = new StreamConnection(
                    index,
                    connections.generation(index),
                    channel,
                    null,
                    now,
                    port,
                    tcpCounts,
                    peers,
                    handshakes,
                    tasks);
            c.nas = nasIndex;
            c.virtualServer = listener.virtualServer();
            c.key = channel.register(selector, SelectionKey.OP_READ, c);
            connections.open(index, c);
            tcpCounts.increment(Counter.CONNECTIONS_ACCEPTED);
        }
    }

    /** The handshake is done: the connection belongs to the NAS entry of its address, if that allows RadSec. */
    private void established(StreamConnection c) throws IOException {
        c.nas = peers.nasOf(
                c.virtualServer, c.engine, c.remote, config.clients(), clientIndex, certificateOnly, "RadSec", counts);
        connections.established(c.nas);
        if (c.engine.getSession().getCreationTime() < c.acceptedAt) {
            increment(Counter.HANDSHAKES_RESUMED); // a session from an earlier connection
        }
    }

    /** Whether a NAS index of {@link RadsecLink#clients} has an established connection (CoA goes there). */
    boolean connected(int nas) {
        return connections.connected(nas);
    }

    /** A CoA or Disconnect-Request for a NAS: to its first established connection (RFC 6614 §2.5). */
    private void onCoa(int msgTypeId, DirectBuffer buffer, int index, int length) {
        int nas = buffer.getInt(index);
        for (int i = 0; i < connections.capacity(); i++) {
            StreamConnection c = connections.get(i);
            if (c != null && c.nas == nas) {
                reply.clear();
                buffer.getBytes(index + 4, reply, length - 4);
                reply.flip();
                try {
                    c.send(reply);
                    increment(Counter.COA_SENT);
                    c.flush();
                } catch (IOException e) {
                    close(c);
                }
                return;
            }
        }
        if (dtls != null && dtls.coa(nas, buffer, index + 4, length - 4)) {
            return;
        }
        increment(Counter.COA_NO_CONNECTION); // the request times out at the sender
    }

    /** A reply from a deciding agent: written to its connection if that is still the same one. */
    private void onReply(int msgTypeId, DirectBuffer buffer, int index, int length) {
        long route = buffer.getLong(index);
        int slot = RadsecLink.connection(route);
        if (slot >= connections.capacity()) {
            if (dtls != null) {
                dtls.reply(slot - connections.capacity(), RadsecLink.generation(route), buffer, index + 8, length - 8);
            } else {
                increment(Counter.REPLIES_STALE);
            }
            return;
        }
        StreamConnection c = connections.get(slot);
        if (c == null || c.generation != RadsecLink.generation(route) || c.nas < 0) {
            increment(Counter.REPLIES_STALE);
            return;
        }
        reply.clear();
        buffer.getBytes(index + 8, reply, length - 8);
        reply.flip();
        try {
            c.send(reply);
            c.counters.increment(Counter.REPLIES); // before the flush: the NAS may read it first
            c.flush();
        } catch (IOException e) {
            close(c);
        }
    }

    private void housekeeping() {
        long handshake = config.handshakeTimeout().toNanos();
        long idle = config.idleTimeout().toNanos();
        for (int i = 0; i < connections.capacity(); i++) {
            StreamConnection c = connections.get(i);
            if (c == null) {
                continue;
            }
            if ((c.nas < 0 && now - c.openedAt > handshake) || (idle > 0 && now - c.lastActivity > idle)) {
                increment(Counter.TIMED_OUT);
                close(c);
            }
        }
        if (dtls != null) {
            dtls.housekeeping(now, handshake);
        }
    }

    private void close(StreamConnection c) {
        if (!connections.close(c.index, c, c.generation, c.nas)) {
            return;
        }
        c.counters.increment(Counter.CONNECTIONS_CLOSED);
        try {
            c.shut();
        } catch (IOException e) {
            LOG.debug("closing RadSec connection from {}: {}", c.remote, e.toString());
        }
    }

    private void increment(Counter counter) {
        counts.increment(counter);
    }

    long get(Counter counter) {
        return counts.get(counter);
    }

    long getTcp(Counter counter) {
        return tcpCounts.get(counter);
    }

    long getDtls(Counter counter) {
        return dtls == null ? 0 : dtls.get(counter);
    }

    int openAssociations() {
        return dtls == null ? 0 : dtls.openAssociations();
    }

    boolean bound() {
        return bound;
    }

    int openConnections() {
        return connections.open();
    }

    /** The server certificate of RadSec and DTLS; {@code null} without one. */
    TlsCredentials credentials() {
        return config.credentials();
    }

    void writeMetrics(PrometheusWriter w, String radiusServer) {
        w.counter("radiusward_server_radsec_total", "RadSec connections and packets by what happened to them");
        counts.write(w, radiusServer);
        w.gauge("radiusward_server_radsec_connections", "Open RadSec connections")
                .sample(connections.open(), "server", radiusServer);
        if (tcpAuth != null) {
            w.counter("radiusward_server_tcp_total", "Plain TCP connections and packets by what happened to them");
            tcpCounts.write(w, radiusServer);
        }
        if (dtls != null) {
            w.counter("radiusward_server_dtls_total", "DTLS associations and packets by what happened to them");
            dtls.counters().write(w, radiusServer);
            w.gauge("radiusward_server_dtls_associations", "Open DTLS associations")
                    .sample(dtls.openAssociations(), "server", radiusServer);
        }
        if (config.credentials() != null) {
            w.counter(
                    "radiusward_server_radsec_tls_reloads_total",
                    "Changes of the RadSec certificate, key, CA or CRL files: loaded, or failed (previous kept)");
            w.sample(config.credentials().reloads(), "server", radiusServer, "result", "loaded");
            w.sample(config.credentials().reloadFailures(), "server", radiusServer, "result", "failed");
        }
    }

    @Override
    public void onClose() {
        tasks.close();
        for (int i = 0; i < connections.capacity(); i++) {
            StreamConnection c = connections.get(i);
            if (c != null) {
                close(c);
            }
        }
        // each on its own: after a start that failed midway some are null, and one failing must not keep the rest open
        quietly(server);
        quietly(tcpAuth);
        quietly(tcpAccounting);
        for (Listener l : others) {
            quietly(l.channel());
        }
        if (dtls != null) {
            try {
                dtls.close();
            } catch (IOException | RuntimeException e) {
                LOG.warn("closing the DTLS sockets: {}", e.toString());
            }
        }
        quietly(selector);
    }

    private static void quietly(java.io.Closeable c) {
        if (c == null) {
            return;
        }
        try {
            c.close();
        } catch (IOException | RuntimeException e) {
            LOG.warn("closing a RadSec socket: {}", e.toString());
        }
    }

    @Override
    public String roleName() {
        return "radsec-agent";
    }
}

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
        PAUSED,
        /** Closed because a reload removed its NAS entry, moved it to another virtual server or changed its match (S4). */
        CLOSED_BY_RELOAD
    }

    private final RadsecConfig config;
    private final HandshakeTasks tasks;
    /** Connections waiting for room in a deciding agent's ring, offered their packet again on every duty cycle. */
    private final java.util.ArrayList<StreamConnection> paused = new java.util.ArrayList<>();

    private final NasRegistry registry;
    private final RadsecLink link;
    private final boolean auth;
    private final UdpAgent.NanoClock clock;
    private final PeerSlots<StreamConnection> connections;
    private final EnumCounters<Counter> counts = new EnumCounters<>(Counter.class);
    private final EnumCounters<Counter> tcpCounts = new EnumCounters<>(Counter.class);
    private final MessageHandler replyHandler = this::onReply;
    private final MessageHandler coaHandler = this::onCoa;
    private final java.util.function.Consumer<SelectionKey> keyHandler = this::onKey;
    private final StreamConnection.Handshakes handshakes = this::established;
    private final ByteBuffer reply = ByteBuffer.allocate(RadiusPacket.MAX_LENGTH);

    /** RadSec, plain TCP and DTLS listeners, default's and every virtual server's (ADR 0074, V5b, V5c). */
    private final Listeners listeners = new Listeners();

    private final VirtualServers virtualServers;
    /** The certificates of virtual servers with their own, for RadSec and DTLS (ADR 0074). */
    private volatile VirtualServerTls ownTls; // replaced by a reload (S3); read once per accepted connection

    private final RadsecPeers peers;
    private final DtlsServer dtls; // null without DTLS
    private final java.util.Set<PortKind> kinds;
    private Selector selector;
    private volatile boolean bound;
    private long now;
    private long nextHousekeeping;

    /**
     * @param link the deciding agents' rings and the stream entries ({@link RadsecLink#entries}), which a reload
     *     replaces
     * @param auth whether Access-Requests are answered (otherwise only accounting)
     */
    RadsecAgent(RadsecConfig config, NasRegistry registry, RadsecLink link, boolean auth, UdpAgent.NanoClock clock) {
        this(config, registry, link, auth, clock, VirtualServers.only("0.0.0.0", 0, -1));
    }

    /**
     * As above with the virtual servers whose RadSec, TCP and DTLS listeners it opens besides {@code default}'s, each
     * with connection pools of its own (ADR 0074).
     */
    RadsecAgent(
            RadsecConfig config,
            NasRegistry registry,
            RadsecLink link,
            boolean auth,
            UdpAgent.NanoClock clock,
            VirtualServers servers) {
        this.config = config;
        this.virtualServers = servers;
        this.ownTls = VirtualServerTls.of(servers, VirtualServers.RADSEC_TLS); // their own needs radsec.enabled too
        this.registry = registry;
        this.link = link;
        this.auth = auth;
        this.clock = clock;
        // by NAS index, as many as a reload may ever give (S4)
        var connectedNas = new java.util.concurrent.atomic.AtomicIntegerArray(StreamClients.MAX);
        this.connections = new PeerSlots<>( // one table for every pool, which a reload resizes (ADR 0074, S2)
                ConnectionPool.TABLE,
                PeerSlots.sizes(config.connections(), servers, ConnectionPool.STREAMS),
                connectedNas);
        this.peers = new RadsecPeers(registry, link, auth);
        int associations = config.dtls().enabled() ? ConnectionPool.TABLE : 0;
        this.tasks = new HandshakeTasks(config.handshakeThreads(), connections.capacity() + associations);
        this.dtls = config.dtls().enabled()
                ? new DtlsServer(
                        config,
                        registry,
                        peers,
                        link,
                        connectedNas,
                        connections.capacity(),
                        tasks,
                        servers,
                        this::credentialsOf)
                : null;
        this.kinds = kinds();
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
                LOG.info(
                        "listening for RadSec on {}",
                        listeners
                                .tcp(selector, config.host(), config.port(), 0, PortKind.RADSEC)
                                .getLocalAddress());
            }
            if (config.plain().enabled()) {
                where = config.host() + ":" + config.plain().authPort() + "/tcp";
                ServerSocketChannel auth =
                        listeners.tcp(selector, config.host(), config.plain().authPort(), 0, PortKind.TCP_AUTH);
                where = config.host() + ":" + config.plain().accountingPort() + "/tcp";
                ServerSocketChannel accounting = listeners.tcp(
                        selector, config.host(), config.plain().accountingPort(), 0, PortKind.TCP_ACCOUNTING);
                LOG.info(
                        "listening for RADIUS over TCP on {} (authentication) and {} (accounting)",
                        auth.getLocalAddress(),
                        accounting.getLocalAddress());
            }
            if (dtls != null) {
                where = config.host() + ":" + config.dtls().port() + "/udp";
                dtls.open(selector, listeners);
            }
            for (VirtualServers.VirtualServer v : virtualServers.all()) {
                String prefix = "virtual-server." + v.name() + ".";
                if (v.index() > 0 && v.radsecPort() >= 0) {
                    where = v.host() + ":" + v.radsecPort() + " (" + prefix + "radsec.port)";
                    LOG.info(
                            "listening for RadSec of virtual server {} on {}",
                            v.name(),
                            listeners
                                    .tcp(selector, v.host(), v.radsecPort(), v.index(), PortKind.RADSEC)
                                    .getLocalAddress());
                }
                if (v.index() > 0 && v.tcpAuthPort() >= 0) {
                    where = v.host() + ":" + v.tcpAuthPort() + "/tcp (" + prefix + "tcp.auth.port)";
                    ServerSocketChannel a =
                            listeners.tcp(selector, v.host(), v.tcpAuthPort(), v.index(), PortKind.TCP_AUTH);
                    where = v.host() + ":" + v.tcpAccountingPort() + "/tcp (" + prefix + "tcp.accounting.port)";
                    ServerSocketChannel b = listeners.tcp(
                            selector, v.host(), v.tcpAccountingPort(), v.index(), PortKind.TCP_ACCOUNTING);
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

    /** The kinds of listener a virtual server may have here. */
    private java.util.Set<PortKind> kinds() {
        java.util.Set<PortKind> kinds =
                java.util.EnumSet.of(PortKind.RADSEC, PortKind.TCP_AUTH, PortKind.TCP_ACCOUNTING);
        if (dtls != null) {
            kinds.add(PortKind.DTLS);
        }
        return kinds;
    }

    /** A listener a reload adds: DTLS's socket opened by the DTLS server, the TCP ones bound by the listeners. */
    private java.nio.channels.NetworkChannel openListener(VirtualServers.VirtualServer v, Listeners.Listener l)
            throws IOException {
        return l.kind() == PortKind.DTLS ? dtls.open(v, l) : null;
    }

    /** Closes the connections or associations a closing listener accepted (V5). */
    private void closeAccepted(Listeners.Listener l) {
        if (l.kind() == PortKind.DTLS) {
            dtls.closeSocket(l);
            return;
        }
        for (int i = 0; i < connections.capacity(); i++) {
            StreamConnection c = connections.get(i);
            if (c != null && c.listener == l) {
                close(c);
            }
        }
    }

    /**
     * The virtual servers after a reload (V5): their listeners opened, moved and closed when the agent next works;
     * after the directory and the NAS registry, so a connection on a new port finds every table grown.
     */
    void virtualServersChanged(VirtualServers servers) {
        connections.resize(servers, ConnectionPool.STREAMS); // before the listeners: a new port finds its pool
        if (dtls != null) {
            dtls.associations().resize(servers, ConnectionPool.DTLS);
        }
        listeners.plan(servers);
    }

    /** Closes a port a virtual server moved away from, with its connections; done when the agent next works. */
    void closePort(int virtualServer, int port) {
        listeners.close(virtualServer, port);
    }

    /** The listeners of the virtual servers and their state, for {@code /state} and the API; any thread. */
    List<Listeners.Port> ports() {
        return listeners.ports();
    }

    /** The credentials virtual server {@code index}'s RadSec and DTLS listeners use: its own, or default's. */
    TlsCredentials credentialsOf(int index) {
        TlsCredentials own = ownTls.credentials(index);
        return own != null ? own : config.credentials();
    }

    /** The stream entries in use, as a reload builds the next from. */
    StreamClients entries() {
        return link.entries();
    }

    /** The next stream entries from a reloaded configuration, on the transports this server runs (S4). */
    StreamClients nextEntries(io.radiusward.common.config.Config raw, NasRegistry fresh) {
        return StreamClients.of(
                fresh,
                config.tcp() ? RadsecConfig.clients(raw, "radsec", RadsecConfig.DEFAULT_SECRET) : Map.of(),
                config.dtls().enabled()
                        ? RadsecConfig.clients(raw, "dtls", RadsecConfig.DEFAULT_DTLS_SECRET)
                        : Map.of(),
                config.plain().enabled() ? raw.namesWhere("nas", "tcp") : java.util.Set.of(),
                link.entries());
    }

    /**
     * Publishes a reload's stream entries (S4), after the NAS registry; the connections and associations of entries
     * removed, moved or matched differently close when the agent next works.
     */
    void entries(StreamClients next) {
        java.util.Set<Integer> closing = next.closing(link.entries());
        link.entries(next);
        if (!closing.isEmpty()) {
            entryCloses.add(closing);
        }
    }

    private final java.util.concurrent.ConcurrentLinkedQueue<java.util.Set<Integer>> entryCloses =
            new java.util.concurrent.ConcurrentLinkedQueue<>();

    /** Closes what entries a reload removed, moved or rebound had open, on the agent's thread. */
    private void closeEntries(java.util.Set<Integer> indexes) {
        for (int i = 0; i < connections.capacity(); i++) {
            StreamConnection c = connections.get(i);
            if (c != null && c.nas >= 0 && indexes.contains(c.nas)) {
                c.counters.increment(Counter.CLOSED_BY_RELOAD);
                close(c);
            }
        }
        if (dtls != null) {
            dtls.closeEntries(indexes);
        }
    }

    /** The certificates of virtual servers with their own, as a reload builds the next from. */
    VirtualServerTls ownTls() {
        return ownTls;
    }

    /**
     * A reload's certificates of virtual servers with their own (S3), before its listeners change: new connections
     * and associations take them, open ones keep their sessions.
     */
    void ownTls(VirtualServerTls next) {
        this.ownTls = next;
    }

    /** The virtual servers with RadSec and DTLS certificates of their own, by name. */
    Map<String, TlsCredentials> ownCredentials() {
        return ownTls.byName();
    }

    private static void reloads(PrometheusWriter w, String radiusServer, String use, TlsCredentials c) {
        w.sample(c.reloads(), "server", radiusServer, "use", use, "result", "loaded");
        w.sample(c.reloadFailures(), "server", radiusServer, "use", use, "result", "failed");
    }

    /** The RadSec and plain TCP connection slots, a range per virtual server (ADR 0074). */
    PeerSlots<StreamConnection> connections() {
        return connections;
    }

    /** The DTLS association slots, a range per virtual server; {@code null} without DTLS. */
    PeerSlots<DtlsServer.Association> associations() {
        return dtls == null ? null : dtls.associations();
    }

    /** {@code default}'s RadSec port as bound (useful when configured as 0); -1 without it. */
    int localPort() {
        return listeners.localPort(0, PortKind.RADSEC);
    }

    /** {@code default}'s plain TCP authentication ({@code true}) or accounting port as bound; -1 without plain TCP. */
    int localTcpPort(boolean authentication) {
        return listeners.localPort(0, authentication ? PortKind.TCP_AUTH : PortKind.TCP_ACCOUNTING);
    }

    /** The port of {@code kind} (RadSec, plain TCP, DTLS) virtual server {@code virtualServer} listens on; -1 for none. */
    int localPort(int virtualServer, PortKind kind) {
        return listeners.localPort(virtualServer, kind);
    }

    /** {@code default}'s DTLS port as bound; -1 without DTLS. */
    int localDtlsPort() {
        return listeners.localPort(0, PortKind.DTLS);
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
        for (java.util.Set<Integer> closing = entryCloses.poll(); closing != null; closing = entryCloses.poll()) {
            closeEntries(closing); // S4: entries a reload removed, moved or rebound
            work++;
        }
        if (listeners.changing()) { // a reload's ports, or a moved-away port closed (V5)
            listeners.change(selector, kinds, this::openListener, this::closeAccepted);
            work++;
        }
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
            if (key.isAcceptable() && key.attachment() instanceof Listeners.Listener l) {
                if (l.kind() == PortKind.RADSEC) {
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

    private void accept(Listeners.Listener listener) throws IOException {
        SocketChannel channel;
        while ((channel = ((ServerSocketChannel) listener.channel()).accept()) != null) {
            int index = connections.free(listener.virtualServer()); // its virtual server's own pool
            if (index < 0) {
                increment(Counter.CONNECTIONS_REFUSED);
                channel.close();
                continue;
            }
            StreamConnection c;
            try { // a setup that fails leaves no socket open: the next connections are still accepted
                channel.configureBlocking(false);
                channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
                channel.setOption(StandardSocketOptions.SO_KEEPALIVE, true);
                int vs = listener.virtualServer();
                VirtualServerTls tls = ownTls; // one set for the engine, as a reload may replace it meanwhile
                TlsCredentials own = tls.credentials(vs);
                SSLEngine engine =
                        (own != null ? own : config.credentials()).current().createSSLEngine(); // ADR 0074
                engine.setUseClientMode(false);
                engine.setNeedClientAuth(true);
                List<String> versions = tls.versions(vs);
                engine.setEnabledProtocols((versions == null ? config.versions() : versions).toArray(String[]::new));
                c = new StreamConnection(
                        index,
                        connections.generation(index),
                        channel,
                        engine,
                        now,
                        PortKind.RADSEC,
                        counts,
                        peers,
                        handshakes,
                        tasks);
                c.virtualServer = listener.virtualServer();
                c.listener = listener;
                engine.beginHandshake();
                c.key = channel.register(selector, SelectionKey.OP_READ, c);
                connections.open(index, c);
            } catch (IOException | RuntimeException e) {
                increment(Counter.CONNECTIONS_REFUSED);
                LOG.debug("RadSec connection not set up: {}", e.toString());
                quietly(channel);
                continue;
            }
            increment(Counter.CONNECTIONS_ACCEPTED);
        }
    }

    /** A plain TCP connection: bound to the NAS entry of its address at once, which must allow TCP. */
    private void acceptPlain(Listeners.Listener listener) throws IOException {
        PortKind port = listener.kind(); // TCP_AUTH or TCP_ACCOUNTING: which requests its connections may carry
        SocketChannel channel;
        while ((channel = ((ServerSocketChannel) listener.channel()).accept()) != null) {
            InetSocketAddress remote = (InetSocketAddress) channel.getRemoteAddress();
            NasClient nas = registry.lookup(listener.virtualServer(), remote.getAddress()); // its listener's only
            Integer nasIndex = nas == null ? null : link.entries().tcp().get(nas.name()); // as reloaded (S4)
            int index = nasIndex == null ? -1 : connections.free(listener.virtualServer()); // its own pool
            if (nasIndex == null || index < 0) {
                tcpCounts.increment(nasIndex == null ? Counter.NAS_REFUSED : Counter.CONNECTIONS_REFUSED);
                channel.close();
                continue;
            }
            StreamConnection c;
            try { // a setup that fails leaves no socket open: the next connections are still accepted
                channel.configureBlocking(false);
                channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
                channel.setOption(StandardSocketOptions.SO_KEEPALIVE, true);
                c = new StreamConnection(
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
                c.listener = listener;
                c.key = channel.register(selector, SelectionKey.OP_READ, c);
                connections.open(index, c);
            } catch (IOException | RuntimeException e) {
                tcpCounts.increment(Counter.CONNECTIONS_REFUSED);
                LOG.debug("RADIUS over TCP connection not set up: {}", e.toString());
                quietly(channel);
                continue;
            }
            tcpCounts.increment(Counter.CONNECTIONS_ACCEPTED);
        }
    }

    /** The handshake is done: the connection belongs to the NAS entry of its address, if that allows RadSec. */
    private void established(StreamConnection c) throws IOException {
        StreamClients entries = link.entries(); // one table for the whole decision, as a reload may replace it
        c.nas = peers.nasOf(
                c.virtualServer,
                c.engine,
                c.remote,
                entries.radsecClients(),
                entries.radsec(),
                entries.radsecByCertificate().of(c.virtualServer),
                "RadSec",
                counts);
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
        if (listeners.any(PortKind.TCP_AUTH)) {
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
                    "Changes of the RadSec certificate, key, CA or CRL files: loaded, or failed (previous kept); by what"
                            + " they serve: default's (radsec) or a virtual server's own (radsec:<name>)");
            reloads(w, radiusServer, "radsec", config.credentials());
            ownTls.byName().forEach((name, c) -> reloads(w, radiusServer, "radsec:" + name, c));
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
        listeners.closeAll(); // each on its own: after a start that failed midway, whatever was opened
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
            LOG.warn("closing the RadSec selector: {}", e.toString());
        }
    }

    @Override
    public String roleName() {
        return "radsec-agent";
    }
}

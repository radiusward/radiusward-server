/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.management.PrometheusWriter;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.StandardSocketOptions;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.util.Map;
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
 * <p>The agent owns the sockets and the connections: listeners, accepting, the TLS handshake and binding a device,
 * slots, housekeeping and closing. What a packet is and where it goes is the {@link TacacsDispatcher}'s.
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
        CONNECTIONS_CLOSED,
        /** Closed because a reload removed its device, moved it to another virtual server or changed it (S4b). */
        CLOSED_BY_RELOAD
    }

    private final TacacsConfig config;
    private final NasRegistry registry;
    private final UdpAgent.NanoClock clock;
    /** The devices by index, which a reload replaces (S4b); shared with the authorization workers. */
    private final java.util.concurrent.atomic.AtomicReference<TacacsDevices> table;

    private final TacacsLink link; // null without authentication
    private final PeerSlots<TacacsConnection> connections;
    private final HandshakeTasks tasks;
    private final EnumCounters<Counter> tlsCounts = new EnumCounters<>(Counter.class);
    private final EnumCounters<Counter> plainCounts = new EnumCounters<>(Counter.class);

    private final TacacsConnection.Handshakes handshakes = this::established;
    private final java.util.function.Consumer<SelectionKey> keyHandler = this::onKey;
    /** What a connection's packets are: checked, answered or handed to their service. */
    private final TacacsDispatcher dispatcher;

    private final TacacsConnection.Packets packets;

    /** TACACS+ listeners over TLS and plain, default's and every virtual server's (ADR 0074, V5d). */
    private final Listeners listeners = new Listeners();

    private final VirtualServers virtualServers;
    /** The certificates of virtual servers with their own (ADR 0074). */
    private volatile VirtualServerTls ownTls; // replaced by a reload (S3)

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
        this(
                config,
                registry,
                clock,
                link,
                authorizations,
                cluster,
                serverId,
                VirtualServers.only("0.0.0.0", 0, -1),
                new java.util.concurrent.atomic.AtomicReference<>());
    }

    /**
     * As above with the virtual servers whose TACACS+ listeners it opens besides {@code default}'s, each with a
     * connection pool of its own (ADR 0074).
     */
    TacacsAgent(
            TacacsConfig config,
            NasRegistry registry,
            UdpAgent.NanoClock clock,
            TacacsLink link,
            TacacsAuthorizations authorizations,
            TacacsClusterLink cluster,
            int serverId,
            VirtualServers servers) {
        this(
                config,
                registry,
                clock,
                link,
                authorizations,
                cluster,
                serverId,
                servers,
                new java.util.concurrent.atomic.AtomicReference<>());
    }

    /**
     * As above with the reference its devices are published in, which the authorization workers read too (S4b).
     */
    TacacsAgent(
            TacacsConfig config,
            NasRegistry registry,
            UdpAgent.NanoClock clock,
            TacacsLink link,
            TacacsAuthorizations authorizations,
            TacacsClusterLink cluster,
            int serverId,
            VirtualServers servers,
            java.util.concurrent.atomic.AtomicReference<TacacsDevices> table) {
        this.virtualServers = servers;
        this.ownTls = VirtualServerTls.of(servers, VirtualServers.TACACS_TLS);
        this.config = config;
        this.registry = registry;
        this.clock = clock;
        this.link = link;
        this.table = table;
        TacacsDevices initial = TacacsDevices.of(registry, config.devices(), TacacsDevices.NONE);
        table.set(initial);
        if (link != null) {
            link.clients = initial.clients;
        }
        this.connections = new PeerSlots<>(
                ConnectionPool.TABLE,
                PeerSlots.sizes(config.connections(), servers, ConnectionPool.TACACS),
                new AtomicIntegerArray(TacacsDevices.MAX)); // by device index, as many as a reload may give
        this.tasks = new HandshakeTasks(config.handshakeThreads(), connections.capacity());
        this.dispatcher = new TacacsDispatcher(
                this, config, connections, link, authorizations, cluster, serverId, virtualServerNames(servers));
        this.packets = dispatcher::packet;
    }

    /** Each virtual server's name as a command carries it (ADR 0074), by index; {@code default}'s stays empty. */
    private static UnsafeBuffer[] virtualServerNames(VirtualServers servers) {
        int length = 1;
        for (VirtualServers.VirtualServer v : servers.all()) {
            length = Math.max(length, v.index() + 1);
        }
        UnsafeBuffer[] names = new UnsafeBuffer[length];
        for (VirtualServers.VirtualServer v : servers.all()) {
            if (v.index() > 0) {
                names[v.index()] = new UnsafeBuffer(v.name().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            }
        }
        return names;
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
                LOG.info(
                        "listening for TACACS+ over TLS on {}",
                        listeners
                                .tcp(selector, config.host(), config.tlsPort(), 0, PortKind.TACACS_TLS)
                                .getLocalAddress());
            }
            if (config.plainPort() >= 0) {
                where = config.host() + ":" + config.plainPort();
                LOG.info(
                        "listening for plain TACACS+ on {}",
                        listeners
                                .tcp(selector, config.host(), config.plainPort(), 0, PortKind.TACACS_PLAIN)
                                .getLocalAddress());
            }
            for (VirtualServers.VirtualServer v : virtualServers.all()) {
                String prefix = "virtual-server." + v.name() + ".";
                if (v.index() > 0 && v.tacacsTlsPort() >= 0) {
                    if (credentialsOf(v.index()) == null) { // neither its own certificate nor default's
                        throw new IllegalStateException(prefix + "tacacs.tls.port: no NAS entry uses TACACS+ over TLS"
                                + " (nas.<name>.tacacs = true), so there is no server certificate to offer");
                    }
                    where = v.host() + ":" + v.tacacsTlsPort() + " (" + prefix + "tacacs.tls.port)";
                    LOG.info(
                            "listening for TACACS+ over TLS of virtual server {} on {}",
                            v.name(),
                            listeners
                                    .tcp(selector, v.host(), v.tacacsTlsPort(), v.index(), PortKind.TACACS_TLS)
                                    .getLocalAddress());
                }
                if (v.index() > 0 && v.tacacsPlainPort() >= 0) {
                    where = v.host() + ":" + v.tacacsPlainPort() + " (" + prefix + "tacacs.plain.port)";
                    LOG.info(
                            "listening for plain TACACS+ of virtual server {} on {}",
                            v.name(),
                            listeners
                                    .tcp(selector, v.host(), v.tacacsPlainPort(), v.index(), PortKind.TACACS_PLAIN)
                                    .getLocalAddress());
                }
            }
            bound = true;
        } catch (IOException e) {
            throw new IllegalStateException("cannot bind TACACS+ socket " + where, e);
        }
    }

    /** The connection slots, a range per virtual server (ADR 0074). */
    PeerSlots<TacacsConnection> connections() {
        return connections;
    }

    /** The TLS ({@code true}) or plain port virtual server {@code virtualServer} listens on; -1 for none. */
    int localPort(int virtualServer, boolean tls) {
        return listeners.localPort(virtualServer, tls ? PortKind.TACACS_TLS : PortKind.TACACS_PLAIN);
    }

    /** {@code default}'s TLS ({@code true}) or plain port as bound; -1 without that listener. */
    int localPort(boolean tls) {
        return localPort(0, tls);
    }

    @Override
    public int doWork() throws IOException {
        now = clock.nanoTime();
        int work = 0;
        work += selector.selectNow(keyHandler); // without the selected-key set's iterator: no allocation
        work += resumeHandshakes();
        work += dispatcher.read(); // the workers' and the cluster's answers
        for (java.util.Set<Integer> closing = deviceCloses.poll(); closing != null; closing = deviceCloses.poll()) {
            closeDevices(closing); // S4b: devices a reload removed, moved or changed
            work++;
        }
        if (listeners.changing()) { // a reload's ports, or a moved-away port closed (V5)
            listeners.change(selector, KINDS, this::openListener, this::closeAccepted);
            work++;
        }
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
        if (key.isAcceptable() && key.attachment() instanceof Listeners.Listener l) {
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

    private void accept(Listeners.Listener listener) throws IOException {
        boolean tls = listener.kind() == PortKind.TACACS_TLS;
        EnumCounters<Counter> counts = tls ? tlsCounts : plainCounts;
        SocketChannel channel;
        while ((channel = ((ServerSocketChannel) listener.channel()).accept()) != null) {
            int device = -1;
            if (!tls) { // bound to its device at once: the address must belong to one with a key, of its listener's
                NasClient nas = registry.lookup(
                        listener.virtualServer(), ((InetSocketAddress) channel.getRemoteAddress()).getAddress());
                Integer index = nas == null ? null : devices().plain().get(nas.name()); // as reloaded (S4b)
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
            int slot = connections.free(listener.virtualServer()); // its virtual server's own pool
            if (slot < 0) {
                counts.increment(Counter.CONNECTIONS_REFUSED);
                channel.close();
                continue;
            }
            TacacsConnection c;
            try { // a setup that fails leaves no socket open: the next connections are still accepted
                channel.configureBlocking(false);
                channel.setOption(StandardSocketOptions.TCP_NODELAY, true);
                channel.setOption(StandardSocketOptions.SO_KEEPALIVE, true);
                SSLEngine engine = null;
                if (tls) {
                    TlsCredentials credentials = credentialsOf(listener.virtualServer());
                    if (credentials == null) { // no certificate, its own or default's: nothing to offer the device
                        throw new IOException("no certificate for this TACACS+ over TLS listener");
                    }
                    engine = credentials.current().createSSLEngine(); // its listener's certificate (ADR 0074)
                    engine.setUseClientMode(false);
                    engine.setNeedClientAuth(true);
                    engine.setEnabledProtocols(TacacsConfig.VERSIONS.toArray(String[]::new));
                }
                c = new TacacsConnection(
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
                c.listener = listener;
                c.key = channel.register(selector, SelectionKey.OP_READ, c);
                connections.open(slot, c);
            } catch (IOException | RuntimeException e) {
                counts.increment(Counter.CONNECTIONS_REFUSED);
                LOG.debug("TACACS+ connection not set up: {}", e.toString());
                quietly(channel);
                continue;
            }
            if (device >= 0) {
                c.device = device;
                connections.established(device);
            }
            counts.increment(Counter.CONNECTIONS_ACCEPTED);
        }
    }

    /** The TLS handshake is done: the connection belongs to the device of its address or certificate, if allowed. */
    private void established(TacacsConnection c) throws IOException {
        TacacsDevices d = devices(); // one table for the whole decision, as a reload may replace it
        int device = RadsecPeers.bind(
                registry,
                c.virtualServer, // its listener's devices only
                c.engine,
                c.remote,
                d.tls(),
                name -> d.device(d.tls().get(name)).identity(),
                d.byCertificate().of(c.virtualServer),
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
                dispatcher.expire(c);
            }
        }
    }

    private void close(TacacsConnection c) {
        if (!connections.close(c.index, c, c.generation, c.device)) {
            return;
        }
        dispatcher.forget(c); // a late commit finds the connection gone
        c.counters.increment(Counter.CONNECTIONS_CLOSED);
        try {
            c.shut();
        } catch (IOException e) {
            LOG.debug("closing TACACS+ connection from {}: {}", c.remote, e.toString());
        }
    }

    /** Answers from the workers for a session or connection that had gone. */
    long staleReplies() {
        return dispatcher.staleReplies();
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

    private static final java.util.Set<PortKind> KINDS =
            java.util.EnumSet.of(PortKind.TACACS_TLS, PortKind.TACACS_PLAIN);

    /** A listener a reload adds, bound by the listeners; over TLS only with a certificate to offer. */
    private java.nio.channels.NetworkChannel openListener(VirtualServers.VirtualServer v, Listeners.Listener l)
            throws IOException {
        if (l.kind() == PortKind.TACACS_TLS && credentialsOf(v.index()) == null) {
            throw new IOException("no certificate to offer: neither its own (virtual-server.<name>.tacacs.tls.*) nor"
                    + " default's, which a NAS entry over TACACS+ over TLS brings (nas.<name>.tacacs = true)");
        }
        return null;
    }

    /** Closes the connections a closing listener accepted (V5). */
    private void closeAccepted(Listeners.Listener l) {
        for (int i = 0; i < connections.capacity(); i++) {
            TacacsConnection c = connections.get(i);
            if (c != null && c.listener == l) {
                close(c);
            }
        }
    }

    /** The devices in use, by index. */
    TacacsDevices devices() {
        return table.get();
    }

    /** The next devices from a reloaded configuration, indexes kept (S4b). */
    TacacsDevices nextDevices(io.radiusward.common.config.Config raw, NasRegistry fresh) {
        return TacacsDevices.of(fresh, TacacsConfig.devices(raw), devices());
    }

    /**
     * Publishes a reload's devices (S4b), after the NAS registry; the connections of devices removed, moved, matched
     * differently or with other settings close when the agent next works.
     */
    void devices(TacacsDevices next) {
        java.util.Set<Integer> closing = next.closing(devices());
        if (link != null) {
            link.clients = next.clients; // first: a login carrying a new index finds its entry
        }
        table.set(next);
        if (!closing.isEmpty()) {
            deviceCloses.add(closing);
        }
    }

    private final java.util.concurrent.ConcurrentLinkedQueue<java.util.Set<Integer>> deviceCloses =
            new java.util.concurrent.ConcurrentLinkedQueue<>();

    /** Closes the connections of devices a reload removed, moved or changed, on the agent's thread. */
    private void closeDevices(java.util.Set<Integer> indexes) {
        for (int i = 0; i < connections.capacity(); i++) {
            TacacsConnection c = connections.get(i);
            if (c != null && c.device >= 0 && indexes.contains(c.device)) {
                c.counters.increment(Counter.CLOSED_BY_RELOAD);
                close(c);
            }
        }
    }

    /** The virtual servers after a reload (V5): their listeners changed when the agent next works. */
    void virtualServersChanged(VirtualServers servers) {
        dispatcher.virtualServerNames(virtualServerNames(servers)); // a new one's records name it
        connections.resize(servers, ConnectionPool.TACACS); // before the listeners: a new port finds its pool
        listeners.plan(servers);
    }

    /** Closes a port a virtual server moved away from, with its connections; done when the agent next works. */
    void closePort(int virtualServer, int port) {
        listeners.close(virtualServer, port);
    }

    /** The listeners of the virtual servers and their state, for {@code /state} and the API; any thread. */
    java.util.List<Listeners.Port> ports() {
        return listeners.ports();
    }

    /** The server certificate of TACACS+ over TLS; {@code null} without one. */
    TlsCredentials credentials() {
        return config.credentials();
    }

    /** The credentials virtual server {@code index}'s TLS listener uses: its own, or default's. */
    TlsCredentials credentialsOf(int index) {
        TlsCredentials own = ownTls.credentials(index);
        return own != null ? own : config.credentials();
    }

    private static void reloads(PrometheusWriter w, String radiusServer, String use, TlsCredentials c) {
        w.sample(c.reloads(), "server", radiusServer, "use", use, "result", "loaded");
        w.sample(c.reloadFailures(), "server", radiusServer, "use", use, "result", "failed");
    }

    /** The certificates of virtual servers with their own, as a reload builds the next from. */
    VirtualServerTls ownTls() {
        return ownTls;
    }

    /** A reload's certificates of virtual servers with their own (S3); new connections take them. */
    void ownTls(VirtualServerTls next) {
        this.ownTls = next;
    }

    /** The virtual servers with TACACS+ certificates of their own, by name. */
    Map<String, TlsCredentials> ownCredentials() {
        return ownTls.byName();
    }

    /** The accounting commands waiting for their commit; {@code null} without a cluster. */
    TacacsAccountingPending pending() {
        return dispatcher.pending();
    }

    /** The workers' authorization requests and slots; {@code null} without rules. */
    TacacsAuthorizations authorizations() {
        return dispatcher.authorizations();
    }

    void writeMetrics(PrometheusWriter w, String radiusServer) {
        w.counter("radiusward_server_tacacs_total", "TACACS+ connections and packets by transport and what happened");
        if (listeners.any(PortKind.TACACS_TLS)) {
            tlsCounts.write(w, radiusServer, "transport", "tls");
        }
        if (listeners.any(PortKind.TACACS_PLAIN)) {
            plainCounts.write(w, radiusServer, "transport", "plain");
        }
        w.gauge("radiusward_server_tacacs_connections", "Open TACACS+ connections")
                .sample(connections.open(), "server", radiusServer);
        w.counter(
                        "radiusward_server_tacacs_replies_stale_total",
                        "Answers from the workers for a TACACS+ session that had gone: answered by a timeout, or closed")
                .sample(dispatcher.staleReplies(), "server", radiusServer);
        if (config.credentials() != null) {
            w.counter(
                    "radiusward_server_tacacs_tls_reloads_total",
                    "Changes of the TACACS+ certificate, key, CA or CRL files: loaded, or failed (previous kept); by"
                            + " what they serve: default's (tacacs) or a virtual server's own (tacacs:<name>)");
            reloads(w, radiusServer, "tacacs", config.credentials());
            ownTls.byName().forEach((name, c) -> reloads(w, radiusServer, "tacacs:" + name, c));
        }
        TacacsAuthorizations authorizations = dispatcher.authorizations();
        if (authorizations != null && authorizations.rules() != null) {
            authorizations.rules().writeMetrics(w, radiusServer);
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
        listeners.closeAll(); // each on its own: after a start that failed midway, whatever was opened
        try {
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

    private static void quietly(java.io.Closeable c) {
        try {
            c.close();
        } catch (IOException e) {
            // closing anyway
        }
    }
}

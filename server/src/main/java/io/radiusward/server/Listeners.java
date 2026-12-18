/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.channels.NetworkChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The listening sockets of a transport agent (RadSec and plain TCP, DTLS, TACACS+): {@code default}'s and each virtual
 * server's alike (ADR 0074), each known by its virtual server and {@link PortKind}. Opened on the agent's thread at
 * start; looked up from any thread; closed one by one, so one that fails to close never keeps the others open.
 *
 * <p>A reload hands over the new virtual servers ({@link #plan}), which the agent applies on its own thread
 * ({@link #change}) as UDP sockets are (V5a): a new port is opened, a removed virtual server's or kind's listener closed
 * with the connections it accepted, and a moved one opened on the new port while the old keeps accepting (draining)
 * until {@link #close} or a restart; closing it closes its connections too, so the move is over. A port that cannot be
 * bound is reported failed and the old one stays. {@code default}'s listeners change with a restart only.
 */
final class Listeners {

    private static final Logger LOG = LogManager.getLogger(Listeners.class);

    /** A listener's state, as {@code /state} and the API report it. */
    enum State {
        LISTENING,
        /** A port its virtual server moved away from: still accepting until closed. */
        DRAINING,
        /** It could not be opened; the reason is in {@link Listener#error}. */
        FAILED
    }

    /** One listening socket, attached to its selection key so the agent knows what accepted a connection. */
    static final class Listener {
        private final int virtualServer;
        private final PortKind kind;
        private final String host;
        /** As configured: 0 for any free port. */
        private final int configuredPort;

        private volatile NetworkChannel channel; // null while it failed
        /** The connections it accepted that are open: on a draining port, who still uses it. The agent writes. */
        private final java.util.concurrent.atomic.AtomicInteger connections =
                new java.util.concurrent.atomic.AtomicInteger();

        /** A connection it accepted opened; the agent's thread. */
        void accepted() {
            connections.incrementAndGet();
        }

        /** A connection it accepted closed; the agent's thread. */
        void released() {
            connections.decrementAndGet();
        }

        private volatile State state;
        private volatile String error;

        Listener(int virtualServer, PortKind kind, String host, int configuredPort, NetworkChannel channel) {
            this.virtualServer = virtualServer;
            this.kind = kind;
            this.host = host;
            this.configuredPort = configuredPort;
            this.channel = channel;
            this.state = State.LISTENING;
        }

        int virtualServer() {
            return virtualServer;
        }

        PortKind kind() {
            return kind;
        }

        NetworkChannel channel() {
            return channel;
        }

        State state() {
            return state;
        }

        /** The port as bound; -1 while it has no socket. */
        int localPort() {
            NetworkChannel c = channel;
            if (c == null) {
                return -1;
            }
            try {
                return ((InetSocketAddress) c.getLocalAddress()).getPort();
            } catch (IOException | RuntimeException e) {
                return -1;
            }
        }

        /** Whether it is on {@code host} and port {@code wanted}, as configured or as bound (0: any port, never). */
        PortPlan.Socket socket() {
            return new PortPlan.Socket(host, configuredPort, localPort());
        }
    }

    /**
     * One listener as reported: the port as bound, or as configured when it failed.
     *
     * @param connections the connections it accepted that are open (DTLS sockets: 0, their associations are not counted)
     */
    record Port(int virtualServer, PortKind kind, String host, int port, State state, String error, int connections) {}

    /**
     * Opens the socket of a listener a reload adds, as the agent's start would: a kind the agent binds itself (DTLS's)
     * bound and registered with its selector, nothing left open when it fails; {@code null} for a TCP listener bound
     * here; an exception for one the agent cannot serve (the reason reported).
     */
    interface Opener {
        NetworkChannel open(VirtualServers.VirtualServer v, Listener listener) throws IOException;
    }

    /** Closes what a listener being closed accepted: its connections or associations. */
    interface Closed {
        void closed(Listener listener);
    }

    private record Close(int virtualServer, int port) {}

    private final List<Listener> all = new CopyOnWriteArrayList<>(); // written by the agent, read from any thread
    private final AtomicReference<VirtualServers> pending = new AtomicReference<>();
    private final ConcurrentLinkedQueue<Close> closes = new ConcurrentLinkedQueue<>();

    /**
     * A TCP listener of {@code virtualServer} for {@code kind} on {@code host:port}, bound and registered with
     * {@code selector} for accepting; nothing left open when binding fails.
     */
    ServerSocketChannel tcp(Selector selector, String host, int port, int virtualServer, PortKind kind)
            throws IOException {
        Listener listener = new Listener(virtualServer, kind, host, port, null);
        ServerSocketChannel channel = bindTcp(selector, listener);
        all.add(listener);
        return channel;
    }

    private static ServerSocketChannel bindTcp(Selector selector, Listener listener) throws IOException {
        ServerSocketChannel channel = ServerSocketChannel.open();
        try {
            channel.bind(new InetSocketAddress(listener.host, listener.configuredPort), 128);
            channel.configureBlocking(false);
            listener.channel = channel;
            channel.register(selector, SelectionKey.OP_ACCEPT, listener);
            return channel;
        } catch (IOException | RuntimeException e) {
            listener.channel = null;
            channel.close();
            throw e;
        }
    }

    /** A socket bound and registered elsewhere (DTLS's), to be found and closed with the rest. */
    Listener add(int virtualServer, PortKind kind, String host, int port, NetworkChannel channel) {
        Listener listener = new Listener(virtualServer, kind, host, port, channel);
        all.add(listener);
        return listener;
    }

    /** The virtual servers after a reload, applied by {@link #change} on the agent's thread; any thread. */
    void plan(VirtualServers next) {
        pending.set(next);
    }

    /** Closes a port {@code virtualServer} moved away from, with its connections, at the next {@link #change}. */
    void close(int virtualServer, int port) {
        closes.add(new Close(virtualServer, port));
    }

    /** Whether a plan or a close waits: what the agent checks on every duty cycle, allocation-free. */
    boolean changing() {
        return pending.get() != null
                || !closes.isEmpty()
                || (failed > 0 && System.nanoTime() - nextRetry >= 0); // the clock only while a port failed
    }

    /** How often listeners that failed to bind are tried again: the port may have been freed meanwhile. */
    static final long RETRY_NS = 10_000_000_000L;

    private long retryNs = RETRY_NS;

    /** For tests: a shorter time between retries. */
    void retryEvery(java.time.Duration every) {
        this.retryNs = every.toNanos();
    }

    /** The virtual servers last applied, which a retry applies again; the agent's thread only. */
    private VirtualServers applied;

    /** The listeners that failed now (read by {@link #changing} on the agent's thread), and when they are tried next. */
    private int failed;

    private long nextRetry;

    /**
     * Applies a plan and the closes asked for, on the agent's thread.
     *
     * @param kinds the kinds of listener the agent has; the TCP ones it binds here, the others with {@code opener}
     * @param closed closes what a closing listener accepted, before its socket closes
     */
    void change(Selector selector, Set<PortKind> kinds, Opener opener, Closed closed) {
        VirtualServers next = pending.getAndSet(null);
        if (next != null) {
            applied = next;
            apply(next, selector, kinds, opener, closed);
        }
        boolean closedOne = false;
        for (Close c = closes.poll(); c != null; c = closes.poll()) {
            for (Listener l : all) {
                if (l.virtualServer == c.virtualServer() && l.state == State.DRAINING && l.localPort() == c.port()) {
                    LOG.info(
                            "closing the moved-away {} port {} of a virtual server, with its connections",
                            l.kind.wireName,
                            c.port());
                    closeListener(l, selector, closed);
                    closedOne = true;
                }
            }
        }
        boolean due = failed > 0 && System.nanoTime() - nextRetry >= 0;
        if (applied != null && next == null && (closedOne || due)) {
            apply(applied, selector, kinds, opener, closed); // a failed one may have waited for the port closed
        }
        int f = 0;
        for (Listener l : all) {
            if (l.state == State.FAILED) {
                f++;
            }
        }
        if (f > 0 && (failed == 0 || due)) {
            nextRetry = System.nanoTime() + retryNs;
        }
        failed = f;
    }

    private void apply(VirtualServers next, Selector selector, Set<PortKind> kinds, Opener opener, Closed closed) {
        for (Listener l : all) {
            if (l.virtualServer > 0 && next.byIndex(l.virtualServer) == null) {
                closeListener(
                        l, selector, closed); // a removed virtual server: its NAS entries are gone, nothing to drain
            }
        }
        for (VirtualServers.VirtualServer v : next.all()) {
            if (v.index() == 0) {
                continue; // default's listeners change with a restart
            }
            for (PortKind kind : kinds) {
                apply(v, kind, v.port(kind), selector, opener, closed);
            }
        }
    }

    private void apply(
            VirtualServers.VirtualServer v,
            PortKind kind,
            int wanted,
            Selector selector,
            Opener opener,
            Closed closed) {
        Listener current = null;
        Listener draining = null;
        Listener failed = null;
        for (Listener l : all) {
            if (l.virtualServer != v.index() || l.kind != kind) {
                continue;
            }
            if (l.state == State.LISTENING) {
                current = l;
            } else if (l.state == State.DRAINING && l.socket().on(v.host(), wanted)) {
                draining = l;
            } else if (l.state == State.FAILED) {
                failed = l;
            }
        }
        PortPlan.Step step = PortPlan.decide(
                v.host(),
                wanted,
                current == null ? null : current.socket(),
                draining == null ? null : draining.socket(),
                failed == null ? null : failed.socket());
        Listener listener;
        switch (step) {
            case CLOSE -> {
                for (Listener l : all) {
                    if (l.virtualServer == v.index() && l.kind == kind) {
                        closeListener(l, selector, closed);
                    }
                }
                return;
            }
            case KEEP -> {
                retire(failed);
                return;
            }
            case LISTEN_AGAIN -> {
                draining.state = State.LISTENING;
                if (current != null) {
                    current.state = State.DRAINING;
                }
                retire(failed);
                return;
            }
            case RETRY -> listener = failed;
            default -> {
                retire(failed);
                listener = new Listener(v.index(), kind, v.host(), wanted, null);
                listener.state = State.FAILED; // until it is open
                all.add(listener);
            }
        }
        try {
            NetworkChannel opened = opener.open(v, listener);
            if (opened == null) {
                bindTcp(selector, listener);
            } else {
                listener.channel = opened;
            }
            listener.error = null;
            listener.state = State.LISTENING;
            if (current != null) {
                current.state = State.DRAINING; // accepts until closed: devices move over meanwhile
            }
            LOG.info(
                    "listening for {} of virtual server {} on {}:{}",
                    kind.wireName,
                    v.name(),
                    v.host(),
                    listener.localPort());
        } catch (IOException | RuntimeException e) {
            listener.channel = null;
            listener.state = State.FAILED;
            listener.error =
                    "cannot listen for " + kind.wireName + " on " + v.host() + ":" + wanted + ": " + e.getMessage();
            LOG.error("virtual server {}: {}", v.name(), listener.error);
        }
    }

    /** A failed attempt no longer wanted: off the report. */
    private void retire(Listener failed) {
        if (failed != null && failed.state == State.FAILED) {
            all.remove(failed);
        }
    }

    /** Closes {@code l} after what it accepted, and forgets it. */
    private void closeListener(Listener l, Selector selector, Closed closed) {
        all.remove(l);
        NetworkChannel channel = l.channel;
        if (channel == null) {
            return; // it failed: nothing open
        }
        // a TCP listener stops accepting first: a device that reconnects as its connection closes must not be queued
        // on a port about to close. DTLS's socket stays for its associations' close_notify, all on this thread.
        boolean accepting = channel instanceof ServerSocketChannel;
        if (accepting) {
            closeChannel(l, channel);
            try {
                // a registered socket stays listening until its key is deregistered, at a select: one now. The
                // selector reports a ready channel again at the next select, so the others lose nothing.
                selector.selectNow(key -> {});
            } catch (IOException | RuntimeException e) {
                LOG.warn(
                        "closing the {} listener of virtual server {}: {}",
                        l.kind.wireName,
                        l.virtualServer,
                        e.toString());
            }
        }
        try {
            closed.closed(l);
        } catch (RuntimeException e) {
            LOG.warn("closing the connections of a {} listener: {}", l.kind.wireName, e.toString());
        }
        if (!accepting) {
            closeChannel(l, channel);
        }
    }

    private static void closeChannel(Listener l, NetworkChannel channel) {
        try {
            channel.close();
        } catch (IOException | RuntimeException e) {
            LOG.warn(
                    "closing the {} listener of virtual server {}: {}", l.kind.wireName, l.virtualServer, e.toString());
        }
    }

    /** The port {@code virtualServer} listens on for {@code kind}, as bound (not a draining one); -1 for none. */
    int localPort(int virtualServer, PortKind kind) {
        for (Listener l : all) {
            if (l.virtualServer == virtualServer && l.kind == kind && l.state == State.LISTENING) {
                return l.localPort();
            }
        }
        return -1;
    }

    /** Every listener of the virtual servers but {@code default} and its state, for {@code /state} and the API. */
    List<Port> ports() {
        List<Port> out = new ArrayList<>();
        for (Listener l : all) {
            if (l.virtualServer > 0) {
                int port = l.state == State.FAILED ? l.configuredPort : l.localPort();
                out.add(new Port(l.virtualServer, l.kind, l.host, port, l.state, l.error, l.connections.get()));
            }
        }
        return out;
    }

    /** Whether any virtual server listens for {@code kind}. */
    boolean any(PortKind kind) {
        return all.stream().anyMatch(l -> l.kind == kind && l.channel != null);
    }

    /** Closes every listener, each on its own: after a start that failed midway, whatever was opened. */
    void closeAll() {
        for (Listener l : all) {
            NetworkChannel channel = l.channel;
            if (channel == null) {
                continue;
            }
            try {
                channel.close();
            } catch (IOException | RuntimeException e) {
                LOG.warn(
                        "closing the {} listener of virtual server {}: {}",
                        l.kind.wireName,
                        l.virtualServer,
                        e.toString());
            }
        }
    }
}

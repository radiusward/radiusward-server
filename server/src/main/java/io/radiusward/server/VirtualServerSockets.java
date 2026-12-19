/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.channels.DatagramChannel;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.function.ToIntFunction;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * An agent's UDP sockets (ADR 0074): {@code default}'s, which the agent opens itself, and those of the other virtual
 * servers. A packet's route names its socket's slot ({@link RadsecLink#udpRoute}), the slot its virtual server, and
 * the reply leaves from that slot's socket. The others receive into {@code default}'s buffer.
 *
 * <p>A reload hands over a plan ({@link #plan}) that the agent applies on its own thread when it next receives (V5a):
 * a new virtual server's port is opened, a removed one's closed, and a moved one opened on the new port while the old
 * keeps answering (draining) until {@link #close} or a restart. A slot is never used again while the process runs,
 * so a reply still under way for a closed socket never leaves from another; {@link VirtualServers#MAX} slots are
 * enough for many changes, and a further one fails, reported, until a restart. Allocation-free while nothing changes.
 */
final class VirtualServerSockets {

    private static final Logger LOG = LogManager.getLogger(VirtualServerSockets.class);

    /** A datagram on one of the sockets: from where, its route, its length in the shared receive buffer. */
    interface Packets {
        void onPacket(InetSocketAddress from, long route, int length);
    }

    /** A socket's state, as {@code /state} and the API report it. */
    enum State {
        LISTENING,
        /** A port a virtual server moved away from: still answering until closed. */
        DRAINING,
        /** It could not be opened; the reason is in {@link Port#error}. */
        FAILED
    }

    /**
     * One socket of a virtual server.
     *
     * @param requests the datagrams it received since it opened: on a draining port, whether NAS clients still use it
     */
    record Port(int virtualServer, String host, int port, State state, String error, int slot, long requests) {}

    /** Datagrams received by each slot's socket; counted on the agent's thread, read from any. */
    private final java.util.concurrent.atomic.AtomicLongArray requests =
            new java.util.concurrent.atomic.AtomicLongArray(VirtualServers.MAX);

    private record Close(int virtualServer, int port) {}

    private final UdpReceiver first;
    private final String socket;
    private final ToIntFunction<VirtualServers.VirtualServer> port;
    private final Packets packets;

    private final UdpReceiver[] slots = new UdpReceiver[VirtualServers.MAX];
    private final UdpReceiver.Datagrams[] handlers = new UdpReceiver.Datagrams[VirtualServers.MAX];
    private final int[] virtualServerOf = new int[VirtualServers.MAX];
    private final String[] names = new String[VirtualServers.MAX];
    private final State[] states = new State[VirtualServers.MAX];
    private final String[] hosts = new String[VirtualServers.MAX];
    private final int[] configuredPorts = new int[VirtualServers.MAX];
    private final String[] errors = new String[VirtualServers.MAX];
    private int used;
    /** The slots received from, in order: {@code default}'s first. */
    private int[] open = {0};

    private int receiveBuffer;
    /** The plan a reload handed over, taken whole by the agent: a second plan replaces the first, never lost. */
    private final java.util.concurrent.atomic.AtomicReference<VirtualServers> pending =
            new java.util.concurrent.atomic.AtomicReference<>();

    private final ConcurrentLinkedQueue<Close> closes = new ConcurrentLinkedQueue<>();
    private volatile List<Port> report = List.of();

    private VirtualServerSockets(
            UdpReceiver first,
            UdpReceiver.Datagrams handler,
            String socket,
            ToIntFunction<VirtualServers.VirtualServer> port,
            Packets packets) {
        this.first = first;
        this.socket = socket;
        this.port = port;
        this.packets = packets;
        slots[0] = first;
        handlers[0] = handler;
        states[0] = State.LISTENING;
        used = 1;
    }

    /** {@code default}'s socket alone. */
    static VirtualServerSockets only(UdpReceiver first, UdpReceiver.Datagrams handler) {
        return new VirtualServerSockets(first, handler, null, null, null);
    }

    /**
     * {@code default}'s socket and one per further virtual server.
     *
     * @param socket what the sockets are, for the log and errors ({@code accounting}, {@code auth})
     * @param port a virtual server's port for this socket
     */
    static VirtualServerSockets of(
            UdpReceiver first,
            UdpReceiver.Datagrams handler,
            VirtualServers servers,
            String socket,
            ToIntFunction<VirtualServers.VirtualServer> port,
            Packets packets) {
        VirtualServerSockets s = new VirtualServerSockets(first, handler, socket, port, packets);
        for (VirtualServers.VirtualServer v : servers.all()) {
            if (v.index() > 0 && port.applyAsInt(v) >= 0) { // none: a virtual server without UDP (ADR 0074)
                s.add(v, port.applyAsInt(v));
            }
        }
        return s;
    }

    /** A slot for {@code v}'s socket on {@code configuredPort}, not yet open; -1 when every slot was used. */
    private int add(VirtualServers.VirtualServer v, int configuredPort) {
        if (used == VirtualServers.MAX) {
            return -1;
        }
        int slot = used++;
        long route = RadsecLink.udpRoute(slot);
        slots[slot] = new UdpReceiver("RADIUS " + socket + " of virtual server " + v.name(), first);
        handlers[slot] = (from, length) -> { // made once, not per packet
            requests.getAndIncrement(slot);
            packets.onPacket(from, route, length);
        };
        virtualServerOf[slot] = v.index();
        names[slot] = v.name();
        hosts[slot] = v.host();
        configuredPorts[slot] = configuredPort;
        return slot;
    }

    /** Opens the further virtual servers' sockets at start; {@code default}'s is the agent's to open. */
    void openOthers(int receiveBuffer) {
        this.receiveBuffer = receiveBuffer;
        for (int slot = 1; slot < used; slot++) {
            if (!openSlot(slot)) {
                throw new IllegalStateException(errors[slot]);
            }
        }
        reopenList();
    }

    private boolean openSlot(int slot) {
        try {
            slots[slot].open(hosts[slot], configuredPorts[slot], receiveBuffer);
            states[slot] = State.LISTENING;
            errors[slot] = null;
            return true;
        } catch (IOException | RuntimeException e) {
            states[slot] = State.FAILED;
            errors[slot] = "cannot bind the " + socket + " socket of virtual server " + names[slot] + " " + hosts[slot]
                    + ":" + configuredPorts[slot] + " (virtual-server." + names[slot] + "." + socket + ".port): "
                    + e.getMessage();
            return false;
        }
    }

    /**
     * The virtual servers after a reload (V5a), applied by the agent when it next receives: called on another thread.
     */
    void plan(VirtualServers next) {
        pending.set(next);
    }

    /** Closes a moved-away port of virtual server {@code virtualServer} (from the API); applied by the agent. */
    void close(int virtualServer, int port) {
        closes.add(new Close(virtualServer, port));
    }

    /** Hands up to {@code batch} waiting datagrams of each socket to its handler; how many there were. */
    int receive(int batch) throws IOException {
        if (pending.get() != null || !closes.isEmpty()) {
            change();
        } else if (failed > 0 && System.nanoTime() - nextRetry >= 0) { // the clock only while a port failed
            retry();
        }
        int work = 0;
        int[] o = open;
        for (int i = 0; i < o.length; i++) {
            int slot = o[i];
            work += slots[slot].receive(batch, handlers[slot]);
        }
        return work;
    }

    /** Applies a plan and the closes asked for, on the agent's thread. */
    private void change() {
        VirtualServers next = pending.getAndSet(null);
        if (next != null) {
            applied = next;
            apply(next);
        }
        boolean closed = false;
        for (Close c = closes.poll(); c != null; c = closes.poll()) {
            for (int slot = 1; slot < used; slot++) {
                if (virtualServerOf[slot] == c.virtualServer()
                        && states[slot] == State.DRAINING
                        && slots[slot].localPort() == c.port()) {
                    closeSlot(slot);
                    closed = true;
                    LOG.info("closed the moved-away {} port {} of a virtual server", socket, c.port());
                }
            }
        }
        if (closed && applied != null) {
            apply(applied); // a port that failed may have waited for the one closed: tried again at once
        }
        reopenList();
    }

    /** Ports that failed, tried again every {@link #RETRY_NS}: the port may have been freed meanwhile. */
    private void retry() {
        if (applied != null) {
            apply(applied);
            reopenList();
        }
        nextRetry = System.nanoTime() + retryNs;
    }

    /** How often ports that failed to bind are tried again. */
    static final long RETRY_NS = 10_000_000_000L;

    private long retryNs = RETRY_NS;

    /** For tests: a shorter time between retries. */
    void retryEvery(java.time.Duration every) {
        this.retryNs = every.toNanos();
    }

    /** The virtual servers last applied, which a retry applies again; the agent's thread only. */
    private VirtualServers applied;

    /** The ports that failed now, and when they are tried next; the agent's thread only. */
    private int failed;

    private long nextRetry;

    private void apply(VirtualServers next) {
        for (int slot = 1; slot < used; slot++) {
            if (states[slot] != null && next.byIndex(virtualServerOf[slot]) == null) {
                closeSlot(slot); // a removed virtual server: its NAS entries are gone, nothing to drain
            }
        }
        for (VirtualServers.VirtualServer v : next.all()) {
            if (v.index() == 0) {
                continue; // default's ports change with a restart
            }
            int wanted = port.applyAsInt(v);
            int current = -1;
            int draining = -1;
            int failed = -1;
            for (int slot = 1; slot < used; slot++) {
                if (virtualServerOf[slot] != v.index()) {
                    continue;
                }
                if (states[slot] == State.LISTENING) {
                    current = slot;
                } else if (states[slot] == State.DRAINING && socket(slot).on(v.host(), wanted)) {
                    draining = slot;
                } else if (states[slot] == State.FAILED) {
                    failed = slot;
                }
            }
            PortPlan.Step step = PortPlan.decide(
                    v.host(),
                    wanted,
                    current >= 0 ? socket(current) : null,
                    draining >= 0 ? socket(draining) : null,
                    failed >= 0 ? socket(failed) : null);
            int slot;
            switch (step) {
                case CLOSE -> {
                    for (int s = 1; s < used; s++) {
                        if (states[s] != null && virtualServerOf[s] == v.index()) {
                            closeSlot(s);
                        }
                    }
                    continue;
                }
                case KEEP -> {
                    retire(failed);
                    continue;
                }
                case LISTEN_AGAIN -> {
                    states[draining] = State.LISTENING;
                    if (current >= 0) {
                        states[current] = State.DRAINING;
                    }
                    retire(failed);
                    continue;
                }
                case RETRY -> slot = failed;
                default -> {
                    retire(failed);
                    slot = add(v, wanted);
                }
            }
            if (slot < 0) {
                LOG.error(
                        "virtual server {}: no {} socket left for its new port; restart the RADIUS server",
                        v.name(),
                        socket);
                continue;
            }
            if (openSlot(slot)) {
                LOG.info(
                        "listening for RADIUS {} of virtual server {} on {}:{}",
                        socket,
                        v.name(),
                        v.host(),
                        slots[slot].localPort());
                if (current >= 0) {
                    states[current] = State.DRAINING; // answers until closed: NAS clients move over meanwhile
                }
            } else {
                LOG.error("virtual server {}: {}", v.name(), errors[slot]);
            }
        }
    }

    /** Whether {@code slot} is on {@code host} and port {@code wanted}, as configured or as bound (0: any port). */
    private PortPlan.Socket socket(int slot) {
        return new PortPlan.Socket(hosts[slot], configuredPorts[slot], slots[slot].localPort());
    }

    /** A failed attempt no longer wanted: off the report, its slot not used again. */
    private void retire(int slot) {
        if (slot >= 0 && states[slot] == State.FAILED) {
            states[slot] = null;
        }
    }

    private void closeSlot(int slot) {
        if (states[slot] == State.LISTENING || states[slot] == State.DRAINING) {
            slots[slot].close();
        }
        states[slot] = null; // gone; the slot is not used again
    }

    private void reopenList() {
        int f = 0;
        for (int slot = 1; slot < used; slot++) {
            if (states[slot] == State.FAILED) {
                f++;
            }
        }
        if (f > 0 && failed == 0) {
            nextRetry = System.nanoTime() + retryNs;
        }
        failed = f;
        List<Integer> list = new ArrayList<>();
        List<Port> ports = new ArrayList<>();
        for (int slot = 0; slot < used; slot++) {
            State s = states[slot];
            if (s == State.LISTENING || s == State.DRAINING) {
                list.add(slot);
            }
            if (s != null) {
                int bound = slots[slot].localPort();
                ports.add(new Port(
                        virtualServerOf[slot],
                        hosts[slot] == null ? "" : hosts[slot],
                        bound >= 0 ? bound : configuredPorts[slot],
                        s,
                        errors[slot],
                        slot,
                        0));
            }
        }
        open = list.stream().mapToInt(Integer::intValue).toArray();
        report = List.copyOf(ports);
    }

    /** The socket a datagram's reply leaves from; {@code null} for a stream's route. */
    DatagramChannel channel(long route) {
        return RadsecLink.isUdp(route) ? slots[RadsecLink.udpSocket(route)].channel() : null;
    }

    /** The virtual server of a datagram's route; 0 ({@code default}) for a stream's. */
    int virtualServer(long route) {
        return RadsecLink.isUdp(route) ? virtualServerOf[RadsecLink.udpSocket(route)] : 0;
    }

    /** The port virtual server {@code index} listens on (not a draining one); -1 when none is open. */
    int localPort(int index) {
        if (index == 0) {
            return first.localPort();
        }
        for (Port p : report) {
            if (p.virtualServer() == index && p.state() == State.LISTENING) {
                return p.port();
            }
        }
        return -1;
    }

    /** Every socket, {@code default}'s included, for {@code /state} and the API; any thread. */
    List<Port> ports() {
        List<Port> now = new ArrayList<>(report.size());
        for (Port p : report) { // the counts as they are now
            now.add(new Port(
                    p.virtualServer(), p.host(), p.port(), p.state(), p.error(), p.slot(), requests.get(p.slot())));
        }
        return now;
    }

    void close() {
        for (int slot = 0; slot < used; slot++) {
            if (states[slot] == State.LISTENING || states[slot] == State.DRAINING) {
                slots[slot].close();
            }
        }
    }
}

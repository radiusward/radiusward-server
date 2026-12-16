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

    /** One socket of a virtual server. */
    record Port(int virtualServer, String host, int port, State state, String error) {}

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
            if (v.index() > 0) {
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
        handlers[slot] = (from, length) -> packets.onPacket(from, route, length); // made once, not per packet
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
            apply(next);
        }
        for (Close c = closes.poll(); c != null; c = closes.poll()) {
            for (int slot = 1; slot < used; slot++) {
                if (virtualServerOf[slot] == c.virtualServer()
                        && states[slot] == State.DRAINING
                        && slots[slot].localPort() == c.port()) {
                    closeSlot(slot);
                    LOG.info("closed the moved-away {} port {} of a virtual server", socket, c.port());
                }
            }
        }
        reopenList();
    }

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
                } else if (states[slot] == State.DRAINING && matches(slot, v.host(), wanted)) {
                    draining = slot;
                } else if (states[slot] == State.FAILED) {
                    failed = slot;
                }
            }
            if (current >= 0
                    && hosts[current].equals(v.host())
                    && (wanted == 0 || wanted == configuredPorts[current])) {
                retire(failed); // as it was (0: any free port, kept); an earlier failed attempt is over
                continue;
            }
            if (draining >= 0) { // moved back to a port still draining: that socket listens again
                states[draining] = State.LISTENING;
                if (current >= 0) {
                    states[current] = State.DRAINING;
                }
                retire(failed);
                continue;
            }
            int slot;
            if (failed >= 0 && matches(failed, v.host(), wanted)) {
                slot = failed; // the same port tried again in its own slot: retries never use up slots
            } else {
                retire(failed);
                slot = add(v, wanted);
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
    private boolean matches(int slot, String host, int wanted) {
        return hosts[slot].equals(host)
                && wanted != 0
                && (wanted == configuredPorts[slot] || wanted == slots[slot].localPort());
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
                        errors[slot]));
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
        return report;
    }

    void close() {
        for (int slot = 0; slot < used; slot++) {
            if (states[slot] == State.LISTENING || states[slot] == State.DRAINING) {
                slots[slot].close();
            }
        }
    }
}

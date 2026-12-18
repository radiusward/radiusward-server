/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The ports and connection pools of the virtual servers across the agents that hold them (ADR 0074): what listens,
 * drains or failed where, for {@code /state} and the API, and closing a port a virtual server moved away from.
 */
final class ServerPorts {

    /** What asking to close a port of a virtual server found. */
    enum PortClose {
        /** It drains: closed when the agents next work, with what it accepted. */
        CLOSING,
        NO_SUCH_VIRTUAL_SERVER,
        /** {@code default}'s ports change with a restart. */
        DEFAULT,
        /** The virtual server listens there now: moving it away comes first. */
        LISTENING,
        /** Not a port of the virtual server. */
        NO_SUCH_PORT
    }

    /** A port's state, UDP or stream alike. */
    enum PortState {
        LISTENING,
        /** Moved away from: still answers until closed. */
        DRAINING,
        /** Could not be bound: tried again, the reason in {@code error}. */
        FAILED
    }

    /**
     * One port of a virtual server, UDP socket or stream listener, as {@code /state} and the API report it.
     *
     * @param port as bound, or as configured when it failed
     * @param requests datagrams received on it (UDP only)
     * @param connections its connections open (TCP-based only)
     */
    record PortReport(
            int virtualServer,
            PortKind kind,
            String host,
            int port,
            PortState state,
            String error,
            long requests,
            int connections) {}

    /**
     * A virtual server's connection pool: its slots, the connections open in it and those refused since start because
     * it was full.
     */
    record Pool(int size, int open, long refused) {}

    private final UdpAgent udpAgent;
    private final AuthAgent authAgent; // null without authentication
    private final RadsecAgent radsecAgent; // null without RadSec, TCP and DTLS
    private final TacacsAgent tacacsAgent; // null without TACACS+
    private final ServerStats stats;
    private final AuthStats authStats;

    ServerPorts(
            UdpAgent udpAgent,
            AuthAgent authAgent,
            RadsecAgent radsecAgent,
            TacacsAgent tacacsAgent,
            ServerStats stats,
            AuthStats authStats) {
        this.udpAgent = udpAgent;
        this.authAgent = authAgent;
        this.radsecAgent = radsecAgent;
        this.tacacsAgent = tacacsAgent;
        this.stats = stats;
        this.authStats = authStats;
    }

    /** Closes {@code port} of virtual server {@code v} if it is one it moved away from; else says why not. */
    PortClose closeDraining(VirtualServers.VirtualServer v, int port) {
        if (v == null) {
            return PortClose.NO_SUCH_VIRTUAL_SERVER;
        }
        if (v.index() == 0) {
            return PortClose.DEFAULT;
        }
        boolean draining = false;
        boolean listening = false;
        for (PortReport p : reports()) {
            if (p.virtualServer() == v.index() && p.port() == port) {
                draining |= p.state() == PortState.DRAINING;
                listening |= p.state() == PortState.LISTENING;
            }
        }
        if (draining) {
            close(v, port);
            return PortClose.CLOSING;
        }
        return listening ? PortClose.LISTENING : PortClose.NO_SUCH_PORT;
    }

    /**
     * Closes the port {@code port} virtual server {@code v} moved away from (V5a), wherever it drains: the UDP sockets,
     * and a stream listener with the connections it accepted (V5); {@code false} for none or {@code default}.
     */
    boolean close(VirtualServers.VirtualServer v, int port) {
        if (v == null || v.index() == 0) {
            return false;
        }
        udpAgent.closePort(v.index(), port);
        if (authAgent != null) {
            authAgent.closePort(v.index(), port);
        }
        if (radsecAgent != null) {
            radsecAgent.closePort(v.index(), port);
        }
        if (tacacsAgent != null) {
            tacacsAgent.closePort(v.index(), port);
        }
        return true;
    }

    /** The RadSec, TCP, DTLS and TACACS+ listeners of the virtual servers and their states (V5). */
    List<Listeners.Port> streams() {
        List<Listeners.Port> all = new ArrayList<>();
        if (radsecAgent != null) {
            all.addAll(radsecAgent.ports());
        }
        if (tacacsAgent != null) {
            all.addAll(tacacsAgent.ports());
        }
        return all;
    }

    /** Every port of every virtual server: UDP accounting and authentication sockets, then the stream listeners. */
    List<PortReport> reports() {
        List<PortReport> out = new ArrayList<>();
        udp(out, PortKind.ACCOUNTING, udpAgent.ports());
        if (authAgent != null) {
            udp(out, PortKind.AUTH, authAgent.ports());
        }
        for (Listeners.Port p : streams()) {
            out.add(new PortReport(
                    p.virtualServer(),
                    p.kind(),
                    p.host(),
                    p.port(),
                    PortState.valueOf(p.state().name()),
                    p.error(),
                    0,
                    p.connections()));
        }
        return out;
    }

    private static void udp(List<PortReport> out, PortKind kind, List<VirtualServerSockets.Port> ports) {
        for (VirtualServerSockets.Port p : ports) {
            out.add(new PortReport(
                    p.virtualServer(),
                    kind,
                    p.host(),
                    p.port(),
                    PortState.valueOf(p.state().name()),
                    p.error(),
                    p.requests(),
                    0));
        }
    }

    /** Every UDP socket of the virtual servers and its state: {@code auth} or accounting. */
    List<VirtualServerSockets.Port> udp(String socket) {
        return socket.equals("auth") ? (authAgent == null ? List.of() : authAgent.ports()) : udpAgent.ports();
    }

    /**
     * The port of {@code kind} virtual server {@code v} listens on, as the caller has it (never looked up again, so a
     * reload cannot race); -1 for none, or one its agent could not bind. Waits briefly for the bind at start.
     */
    int port(VirtualServers.VirtualServer v, PortKind kind) {
        if (v == null) {
            return -1;
        }
        return switch (kind) {
            case ACCOUNTING -> {
                RadiusServer.awaitBound(() -> stats.bound());
                yield udpAgent.localPort(v.index()); // by index: v may be gone from the newest set
            }
            case AUTH -> {
                if (authAgent == null) {
                    yield -1;
                }
                RadiusServer.awaitBound(() -> authStats.bound());
                yield authAgent.localPort(v.index());
            }
            case TACACS_TLS, TACACS_PLAIN -> { // V5d
                if (tacacsAgent == null) {
                    yield -1;
                }
                RadiusServer.awaitBound(() -> tacacsAgent.bound() || tacacsAgent.failed());
                yield tacacsAgent.localPort(v.index(), kind == PortKind.TACACS_TLS);
            }
            case RADSEC, DTLS, TCP_AUTH, TCP_ACCOUNTING -> { // V5b, V5c
                if (radsecAgent == null) {
                    yield -1;
                }
                RadiusServer.awaitBound(() -> radsecAgent.bound() || radsecAgent.failed());
                yield radsecAgent.localPort(v.index(), kind);
            }
        };
    }

    /**
     * Every port virtual server {@code v} listens on, as {@code port/udp} or {@code port/tcp}, with the
     * {@link PortKind} it is; {@code default}'s included.
     */
    Map<String, PortKind> listening(VirtualServers.VirtualServer v) {
        Map<String, PortKind> ports = new LinkedHashMap<>();
        for (PortKind kind : PortKind.values()) {
            int port = port(v, kind);
            if (port > 0) {
                ports.put(port + "/" + kind.protocol, kind);
            }
        }
        return ports;
    }

    /**
     * The ports {@code v} listens on that {@code server.exposed.ports} of {@code servers} leaves out (V5e); none when
     * it is not set.
     */
    List<String> notExposed(VirtualServers.VirtualServer v, VirtualServers servers) {
        List<String> missing = new ArrayList<>();
        if (servers.exposed(1, false) == null) {
            return missing; // server.exposed.ports not set: nothing is said
        }
        listening(v).forEach((port, what) -> {
            String[] p = port.split("/");
            if (Boolean.FALSE.equals(servers.exposed(Integer.parseInt(p[0]), p[1].equals("tcp")))) {
                missing.add(port);
            }
        });
        return missing;
    }

    /** Virtual server {@code v}'s pool {@code pool}; {@code null} when it has none (no such listener). */
    Pool pool(VirtualServers.VirtualServer v, ConnectionPool pool) {
        PeerSlots<?> slots = switch (pool) {
            case STREAMS -> radsecAgent == null ? null : radsecAgent.connections();
            case DTLS -> radsecAgent == null ? null : radsecAgent.associations();
            case TACACS -> tacacsAgent == null ? null : tacacsAgent.connections();
        };
        if (v == null || slots == null || slots.size(v.index()) == 0) {
            return null;
        }
        return new Pool(slots.size(v.index()), slots.open(v.index()), slots.refused(v.index()));
    }
}

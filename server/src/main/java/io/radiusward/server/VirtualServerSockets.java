/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.channels.DatagramChannel;
import java.util.function.ToIntFunction;

/**
 * An agent's UDP sockets, one per virtual server (ADR 0074): {@code default}'s first, which the agent opens itself,
 * then the others' on their own ports. A packet carries its socket in its route ({@link RadsecLink#udpRoute}), and
 * the reply leaves from that socket. The others receive into {@code default}'s buffer. Allocation-free after
 * construction; used on the agent's thread only.
 */
final class VirtualServerSockets {

    /** A datagram on one of the sockets: from where, its route, its length in the shared receive buffer. */
    interface Packets {
        void onPacket(InetSocketAddress from, long route, int length);
    }

    private final UdpReceiver[] sockets;
    private final UdpReceiver.Datagrams[] handlers;
    private final VirtualServers servers;
    private final String socket;
    private final ToIntFunction<VirtualServers.VirtualServer> port;

    private VirtualServerSockets(
            UdpReceiver[] sockets,
            UdpReceiver.Datagrams[] handlers,
            VirtualServers servers,
            String socket,
            ToIntFunction<VirtualServers.VirtualServer> port) {
        this.sockets = sockets;
        this.handlers = handlers;
        this.servers = servers;
        this.socket = socket;
        this.port = port;
    }

    /** {@code default}'s socket alone. */
    static VirtualServerSockets only(UdpReceiver first, UdpReceiver.Datagrams handler) {
        return new VirtualServerSockets(
                new UdpReceiver[] {first}, new UdpReceiver.Datagrams[] {handler}, null, null, null);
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
        UdpReceiver[] all = new UdpReceiver[servers.size()];
        UdpReceiver.Datagrams[] each = new UdpReceiver.Datagrams[servers.size()];
        all[0] = first;
        each[0] = handler;
        for (int i = 1; i < all.length; i++) {
            long route = RadsecLink.udpRoute(i);
            all[i] = new UdpReceiver(
                    "RADIUS " + socket + " of virtual server " + servers.get(i).name(), first);
            each[i] = (from, length) -> packets.onPacket(from, route, length); // made once, not per packet
        }
        return new VirtualServerSockets(all, each, servers, socket, port);
    }

    /** Opens the further virtual servers' sockets; {@code default}'s is the agent's to open. */
    void openOthers(int receiveBuffer) {
        for (int i = 1; i < sockets.length; i++) {
            VirtualServers.VirtualServer v = servers.get(i);
            int p = port.applyAsInt(v);
            try {
                sockets[i].open(v.host(), p, receiveBuffer);
            } catch (IOException e) {
                throw new IllegalStateException(
                        "cannot bind the " + socket + " socket of virtual server " + v.name() + " " + v.host() + ":" + p
                                + " (virtual-server." + v.name() + "." + socket + ".port)",
                        e);
            }
        }
    }

    /** Hands up to {@code batch} waiting datagrams of each socket to its handler; how many there were. */
    int receive(int batch) throws IOException {
        int work = 0;
        for (int i = 0; i < sockets.length; i++) {
            work += sockets[i].receive(batch, handlers[i]);
        }
        return work;
    }

    /** The socket a datagram's reply leaves from; {@code null} for a stream's route. */
    DatagramChannel channel(long route) {
        return RadsecLink.isUdp(route) ? sockets[RadsecLink.udpSocket(route)].channel() : null;
    }

    /** The port of virtual server {@code index}'s socket actually bound; -1 before it is open. */
    int localPort(int index) {
        return sockets[index].localPort();
    }

    int size() {
        return sockets.length;
    }

    void close() {
        for (UdpReceiver s : sockets) {
            s.close();
        }
    }
}

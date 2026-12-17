/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import org.agrona.BufferUtil;
import org.agrona.DirectBuffer;
import org.agrona.MutableDirectBuffer;
import org.agrona.concurrent.UnsafeBuffer;
import org.agrona.concurrent.ringbuffer.OneToOneRingBuffer;
import org.agrona.concurrent.ringbuffer.RingBuffer;
import org.agrona.concurrent.ringbuffer.RingBufferDescriptor;

/**
 * Between the {@link RadsecAgent} and the agents that decide packets (ADR 0034): a request read from a TLS connection
 * goes to the {@link AuthAgent} or the {@link UdpAgent} as if it were a datagram, with its route and NAS entry; their
 * reply comes back with the route. A route names a connection and its generation, so a late reply to a closed
 * connection is never written into the next one using its place. One producer and one consumer per ring; a full
 * ring drops the packet, as a full socket buffer would.
 */
final class RadsecLink {

    /** Requests: route (8), NAS index (4), packet. Replies: route (8), packet. */
    static final int PACKET_MSG = 1;
    /** The route of a packet that came over UDP on {@code default}'s socket: answered from that socket. */
    static final long UDP = -1;

    /**
     * The route of a packet that came over UDP on the socket of virtual server {@code socket} (ADR 0074): -1 for
     * {@code default}, -2, -3 … for the others, answered from the same socket. These values have bits 16–63 all set,
     * which no TACACS+ route has ({@link TacacsLink}), and a RadSec route is never negative.
     */
    static long udpRoute(int socket) {
        return -1L - socket;
    }

    /** Whether a route is a datagram's (from any virtual server's socket). */
    static boolean isUdp(long route) {
        return route < 0 && route >= -VirtualServers.MAX;
    }

    /** The socket (virtual server index) of a datagram's route. */
    static int udpSocket(long route) {
        return (int) (-1L - route);
    }

    private static final int RING_CAPACITY = 1 << 20;

    /**
     * The NAS entries allowed over RadSec, DTLS and TCP by index, with that transport's secret; a request carries its
     * index. {@code null} at an index a reload removed. Replaced with {@link #entries} by a reload (ADR 0074, S4).
     */
    volatile NasClient[] clients;

    private volatile StreamClients entries;

    final RingBuffer toAuth = ring();
    final RingBuffer fromAuth = ring();
    final RingBuffer toAccounting = ring();
    final RingBuffer fromAccounting = ring();
    /** CoA and Disconnect-Requests for a NAS's connection: NAS index (4), packet (ADR 0036). */
    final RingBuffer toNas = ring();
    /** Their ACKs and NAKs: NAS index (4), packet. */
    final RingBuffer fromNas = ring();

    RadsecLink(StreamClients entries) {
        this.entries = entries;
        this.clients = entries.clients;
    }

    /** For tests: these entries by index, no transport naming them. */
    RadsecLink(NasClient[] clients) {
        this.entries = StreamClients.NONE;
        this.clients = clients;
    }

    /** The stream entries in use: each transport's by name, those found by certificate alone. */
    StreamClients entries() {
        return entries;
    }

    /** A reload's stream entries (S4), after the NAS registry: indexes kept, new ones after them. */
    void entries(StreamClients next) {
        this.clients = next.clients; // first: a request carrying a new index finds its entry
        this.entries = next;
    }

    /**
     * A reply to where its request came from: over UDP from {@code channel} ({@code buffer} holds it), or to the
     * RadSec agent for the request's connection ({@code view} holds it). {@code false} if it could not be sent; the NAS
     * retransmits.
     */
    static boolean sendReply(
            RingBuffer toRadsec,
            java.nio.channels.DatagramChannel channel,
            java.nio.ByteBuffer buffer,
            DirectBuffer view,
            int length,
            java.net.InetSocketAddress to,
            long route) {
        if (!isUdp(route)) {
            return toRadsec != null && reply(toRadsec, route, view, 0, length); // no ring: no RadSec
        }
        buffer.clear().limit(length);
        try {
            return channel.send(buffer, to) == length;
        } catch (java.io.IOException e) {
            return false;
        }
    }

    static long route(int connection, int generation) {
        return ((long) generation << 32) | connection;
    }

    static int connection(long route) {
        return (int) route;
    }

    static int generation(long route) {
        return (int) (route >>> 32);
    }

    /** A request for an agent; {@code false} when its ring is full. */
    static boolean request(RingBuffer ring, long route, int nas, DirectBuffer packet, int offset, int length) {
        int index = ring.tryClaim(PACKET_MSG, 12 + length);
        if (index <= 0) {
            return false;
        }
        MutableDirectBuffer b = ring.buffer();
        b.putLong(index, route);
        b.putInt(index + 8, nas);
        b.putBytes(index + 12, packet, offset, length);
        ring.commit(index);
        return true;
    }

    /** A reply for the RadSec agent; {@code false} when its ring is full. */
    static boolean reply(RingBuffer ring, long route, DirectBuffer packet, int offset, int length) {
        int index = ring.tryClaim(PACKET_MSG, 8 + length);
        if (index <= 0) {
            return false;
        }
        MutableDirectBuffer b = ring.buffer();
        b.putLong(index, route);
        b.putBytes(index + 8, packet, offset, length);
        ring.commit(index);
        return true;
    }

    private static RingBuffer ring() {
        return new OneToOneRingBuffer(new UnsafeBuffer(
                BufferUtil.allocateDirectAligned(RING_CAPACITY + RingBufferDescriptor.TRAILER_LENGTH, 64)));
    }
}

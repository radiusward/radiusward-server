/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import org.agrona.BufferUtil;
import org.agrona.concurrent.UnsafeBuffer;
import org.agrona.concurrent.ringbuffer.OneToOneRingBuffer;
import org.agrona.concurrent.ringbuffer.RingBuffer;
import org.agrona.concurrent.ringbuffer.RingBufferDescriptor;

/**
 * Between the {@link TacacsAgent} and the {@link AuthAgent} (ADR 0070): a TACACS+ login becomes an Access-Request
 * that the auth agent decides like one from RadSec, with the identity stores, check items, reject delay and
 * authentication log RADIUS uses; its reply comes back with the route. Messages are {@link RadsecLink}'s: requests
 * route (8), device index (4), packet; replies route (8), packet. One producer and one consumer per ring.
 *
 * <p>A route names a connection and its generation, a session on it and the session's generation, so a reply that
 * comes after its session or connection has gone is never taken for the next one in their place. Its top bit is set:
 * the auth agent tells a TACACS+ route from a RadSec route ({@code >= 0}) and from {@link RadsecLink#UDP} (-1) by it.
 */
final class TacacsLink {

    private static final int RING_CAPACITY = 1 << 20;

    /**
     * At most this many connections: their index takes 16 bits of a route, and the last index is left out so that no
     * route ever has bits 16–63 all set, as the UDP routes of {@link RadsecLink#udpRoute} have.
     */
    static final int MAX_CONNECTIONS = 0xFFFF;

    /**
     * The devices, as the NAS entries whose secret signs their Access-Requests; a request carries its index. Replaced
     * by a reload (S4b); {@code null} at an index it removed.
     */
    volatile NasClient[] clients;

    final RingBuffer toAuth = ring();
    final RingBuffer fromAuth = ring();

    TacacsLink(NasClient[] clients) {
        this.clients = clients;
    }

    /** The route of a session: connection (16 bits), its generation (31), session (8) and its generation (8). */
    static long route(int connection, int connectionGeneration, int session, int sessionGeneration) {
        return Long.MIN_VALUE
                | ((long) (connectionGeneration & 0x7FFF_FFFF) << 32)
                | ((long) (connection & 0xFFFF) << 16)
                | ((session & 0xFF) << 8)
                | (sessionGeneration & 0xFF);
    }

    /** Whether a route is a TACACS+ session's (not a datagram's, not a RadSec connection's). */
    static boolean tacacs(long route) {
        return route < 0 && !RadsecLink.isUdp(route);
    }

    static int connection(long route) {
        return (int) (route >>> 16) & 0xFFFF;
    }

    static int connectionGeneration(long route) {
        return (int) (route >>> 32) & 0x7FFF_FFFF;
    }

    static int session(long route) {
        return (int) (route >>> 8) & 0xFF;
    }

    static int sessionGeneration(long route) {
        return (int) route & 0xFF;
    }

    private static RingBuffer ring() {
        return new OneToOneRingBuffer(new UnsafeBuffer(
                BufferUtil.allocateDirectAligned(RING_CAPACITY + RingBufferDescriptor.TRAILER_LENGTH, 64)));
    }
}

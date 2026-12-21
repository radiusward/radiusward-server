/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.net.InetSocketAddress;

/** A home server: its identifiers in flight, its health, its counters. Used by the proxy's thread; counters and liveness are read by metrics. */
final class HomeState {
    final int index; // in the proxy's list of home servers
    final ProxyConfig.Home config;
    final InetSocketAddress address;
    final int[] slotById = new int[256];
    final byte[] statusAuthenticator = new byte[16];
    final EnumCounters<Proxy.Counter> counts = new EnumCounters<>(Proxy.Counter.class);
    int nextId;
    volatile boolean alive = true;
    /** Taken out of its pools for maintenance (ADR 0079): no new request; its status checks go on. */
    volatile boolean drained;

    long waitingSince; // first request sent since the last answer; 0 while answered
    long nextStatus;
    int statusId = -1;
    long statusSentAt; // nanoTime of the last Status-Server probe

    /** When it last answered (wall clock, ms), 0 never; written by the proxy's thread, read by the API (S13). */
    volatile long lastAnswerMillis;

    /** Its round trip, smoothed over the last answers (an eighth of each new one); 0 before one. */
    volatile long roundTripNanos;

    /** An answer after {@code nanos}: its round trip counts in. On the proxy's thread; allocates nothing. */
    void answered(long nanos) {
        long r = roundTripNanos;
        roundTripNanos = r == 0 ? nanos : r + (nanos - r) / 8;
        lastAnswerMillis = System.currentTimeMillis();
    }

    final HomeConnection tls; // RadSec, TCP or DTLS home servers (ADR 0055); null over UDP

    HomeState(int index, ProxyConfig.Home config) {
        this(
                index,
                config,
                switch (config.transport()) {
                    case TLS -> TlsClient.context(config.certificate(), config.key(), config.ca());
                    case DTLS -> TlsClient.context(config.certificate(), config.key(), config.ca(), "DTLS");
                    default -> null;
                });
    }

    HomeState(int index, ProxyConfig.Home config, javax.net.ssl.SSLContext context) {
        this(index, config, connection(config, context));
    }

    /** @param connection its stream or DTLS connection; {@code null} over UDP. Given as it is, for tests. */
    HomeState(int index, ProxyConfig.Home config, HomeConnection connection) {
        this.index = index;
        this.config = config;
        this.address = new InetSocketAddress(config.address(), config.port());
        this.tls = connection;
        java.util.Arrays.fill(slotById, -1);
    }

    private static HomeConnection connection(ProxyConfig.Home config, javax.net.ssl.SSLContext context) {
        InetSocketAddress address = new InetSocketAddress(config.address(), config.port());
        String serverName = config.serverName() != null ? config.serverName() : config.host();
        return switch (config.transport()) {
            case TLS -> new TlsClient(context, serverName, address);
            case DTLS -> new HomeDtlsClient(context, serverName, address);
            case TCP -> new HomeTcpClient(address);
            case UDP -> null;
        };
    }

    int allocateId(int slot) {
        for (int n = 0; n < 256; n++) {
            int id = (nextId + n) & 0xFF;
            if (slotById[id] == -1) {
                slotById[id] = slot;
                nextId = (id + 1) & 0xFF;
                return id;
            }
        }
        return -1;
    }
}

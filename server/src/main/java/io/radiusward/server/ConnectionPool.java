/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

/**
 * The connection pools of the stream transports (ADR 0074): {@code default} and every virtual server with listeners of
 * a pool's kinds have one of their own, so connections to one virtual server never take another's slots. Each kind's
 * pools share one table of {@link #TABLE} slots, which together they never exceed, so a reload resizes and adds them
 * (ADR 0074, S2); {@code default}'s change with a restart.
 */
enum ConnectionPool {
    /** RadSec and plain TCP connections, which share one pool as they share one agent. */
    STREAMS("radsec", "radsec.connections", "radsec.connections"),
    DTLS("dtls", "dtls.associations", "radsec.dtls.associations"),
    TACACS("tacacs", "tacacs.connections", "tacacs.connections");

    /**
     * The slots of a kind's table, which all its pools together never exceed: what a TACACS+ route numbers
     * ({@link TacacsLink#MAX_CONNECTIONS}), and the same for the others, about a megabyte each.
     */
    static final int TABLE = TacacsLink.MAX_CONNECTIONS;

    /** The size of a virtual server's pool when its key is not set: {@code default}'s own default. */
    static final int DEFAULT_SIZE = 256;

    /** Its name in {@code /state}, the API and the metrics' {@code pool} label. */
    final String wireName;
    /** Its key under {@code virtual-server.<name>.}. */
    final String key;
    /** {@code default}'s key. */
    final String defaultKey;
    /** The most slots it may have: its kind's whole table. */
    final int max = TABLE;

    ConnectionPool(String wireName, String key, String defaultKey) {
        this.wireName = wireName;
        this.key = key;
        this.defaultKey = defaultKey;
    }

    /** The pool whose slots a port's peers take; {@code null} for the UDP RADIUS ports, which have none. */
    static ConnectionPool of(PortKind kind) {
        return switch (kind) {
            case RADSEC, TCP_AUTH, TCP_ACCOUNTING -> STREAMS;
            case DTLS -> DTLS;
            case TACACS_TLS, TACACS_PLAIN -> TACACS;
            case ACCOUNTING, AUTH -> null;
        };
    }
}

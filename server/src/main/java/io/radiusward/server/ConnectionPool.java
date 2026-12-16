/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

/**
 * The connection pools of the stream transports (ADR 0074): {@code default} and every virtual server with listeners of
 * a pool's kinds have one of their own, so connections to one virtual server never take another's slots. Sized at
 * start, as the listeners they serve.
 */
enum ConnectionPool {
    /** RadSec and plain TCP connections, which share one pool as they share one agent. */
    STREAMS("radsec", "radsec.connections", "radsec.connections", Integer.MAX_VALUE),
    DTLS("dtls", "dtls.associations", "radsec.dtls.associations", Integer.MAX_VALUE),
    /** All TACACS+ pools together number at most {@link TacacsLink#MAX_CONNECTIONS}, the routes' limit. */
    TACACS("tacacs", "tacacs.connections", "tacacs.connections", TacacsLink.MAX_CONNECTIONS);

    /** The size of a virtual server's pool when its key is not set: {@code default}'s own default. */
    static final int DEFAULT_SIZE = 256;

    /** Its name in {@code /state}, the API and the metrics' {@code pool} label. */
    final String wireName;
    /** Its key under {@code virtual-server.<name>.}. */
    final String key;
    /** {@code default}'s key. */
    final String defaultKey;
    /** The most slots it may have. */
    final int max;

    ConnectionPool(String wireName, String key, String defaultKey, int max) {
        this.wireName = wireName;
        this.key = key;
        this.defaultKey = defaultKey;
        this.max = max;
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

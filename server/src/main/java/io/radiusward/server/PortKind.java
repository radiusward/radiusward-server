/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

/**
 * The ports a virtual server can listen on (ADR 0074), each with every name it goes by: in {@code /state} and the port
 * state rows, on the wire, in the configuration and in the API. In the order the API lists them.
 */
enum PortKind {
    ACCOUNTING("accounting", "udp", "accounting.port", "accounting", "udp"),
    AUTH("auth", "udp", "auth.port", "auth", "udp"),
    RADSEC("radsec", "tcp", "radsec.port", "radsec", "tls"),
    DTLS("dtls", "udp", "dtls.port", "dtls", "dtls"),
    TACACS_TLS("tacacs-tls", "tcp", "tacacs.tls.port", "tacacs", "tls"),
    TACACS_PLAIN("tacacs-plain", "tcp", "tacacs.plain.port", "tacacs", "tcp"),
    TCP_AUTH("tcp-auth", "tcp", "tcp.auth.port", "auth", "tcp"),
    TCP_ACCOUNTING("tcp-accounting", "tcp", "tcp.accounting.port", "accounting", "tcp");

    /** Its name in {@code /state}'s port lists and the port state rows ({@code tcp-auth}). */
    final String wireName;
    /** {@code udp} or {@code tcp}: what {@code server.exposed.ports} names it by. */
    final String protocol;
    /** Its key under {@code virtual-server.<name>.} ({@code tcp.auth.port}). */
    final String key;
    /** The {@code socket} and {@code transport} the API shows for it. */
    final String apiSocket;

    final String apiTransport;

    PortKind(String wireName, String protocol, String key, String apiSocket, String apiTransport) {
        this.wireName = wireName;
        this.protocol = protocol;
        this.key = key;
        this.apiSocket = apiSocket;
        this.apiTransport = apiTransport;
    }

    /**
     * Whether it changes with a restart only (V5b–V5d): the NAS entries bound to its connections are read at start.
     * The UDP accounting and authentication ports move with a reload (V5a).
     */
    boolean restartOnly() {
        return this != ACCOUNTING && this != AUTH;
    }

    /** The kind named {@code wireName}; an {@link IllegalArgumentException} for a name no kind has. */
    static PortKind of(String wireName) {
        for (PortKind k : values()) {
            if (k.wireName.equals(wireName)) {
                return k;
            }
        }
        throw new IllegalArgumentException("no port kind " + wireName);
    }
}

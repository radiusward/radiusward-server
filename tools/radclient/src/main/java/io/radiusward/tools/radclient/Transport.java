/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import javax.net.ssl.SSLContext;

/**
 * How a load generator's requests travel: UDP datagrams (the default), or long-lived links to each server: streams,
 * plain TCP (RFC 6613) or RadSec, TLS over TCP (RFC 6614), or DTLS associations over UDP (RFC 7360).
 *
 * @param connections links to each server (links only)
 * @param tls the client's TLS context (RadSec, and DTLS from a {@code "DTLS"} context)
 */
public record Transport(Kind kind, int connections, SSLContext tls) {

    public enum Kind {
        UDP,
        TCP,
        RADSEC,
        DTLS
    }

    public static final Transport UDP = new Transport(Kind.UDP, 0, null);

    public Transport {
        if (kind != Kind.UDP && connections < 1) {
            throw new IllegalArgumentException("a stream transport needs at least one connection per server");
        }
        if ((kind == Kind.RADSEC || kind == Kind.DTLS) && tls == null) {
            throw new IllegalArgumentException(
                    kind == Kind.RADSEC ? "RadSec needs a TLS context" : "DTLS needs a TLS context");
        }
    }

    /** Long-lived links (streams or DTLS associations) instead of plain datagrams. */
    public boolean stream() {
        return kind != Kind.UDP;
    }

    /** RadSec and DTLS: one port (2083) for every packet type, with TLS. */
    public boolean secure() {
        return kind == Kind.RADSEC || kind == Kind.DTLS;
    }

    /** The same transport with {@code n} streams to each server. */
    public Transport withConnections(int n) {
        return kind == Kind.UDP ? this : new Transport(kind, n, tls);
    }
}

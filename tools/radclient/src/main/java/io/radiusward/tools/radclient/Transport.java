/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import javax.net.ssl.SSLContext;

/**
 * How a load generator's requests travel: UDP datagrams (the default), or long-lived streams to each server, plain TCP
 * (RFC 6613) or RadSec, TLS over TCP (RFC 6614).
 *
 * @param connections streams to each server (streams only)
 * @param tls the client's TLS context (RadSec only)
 */
public record Transport(Kind kind, int connections, SSLContext tls) {

    public enum Kind {
        UDP,
        TCP,
        RADSEC
    }

    public static final Transport UDP = new Transport(Kind.UDP, 0, null);

    public Transport {
        if (kind != Kind.UDP && connections < 1) {
            throw new IllegalArgumentException("a stream transport needs at least one connection per server");
        }
        if (kind == Kind.RADSEC && tls == null) {
            throw new IllegalArgumentException("RadSec needs a TLS context");
        }
    }

    public boolean stream() {
        return kind != Kind.UDP;
    }

    /** The same transport with {@code n} streams to each server. */
    public Transport withConnections(int n) {
        return kind == Kind.UDP ? this : new Transport(kind, n, tls);
    }
}

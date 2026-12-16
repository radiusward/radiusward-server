/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.client.RadiusClient;
import io.radiusward.client.Response;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * One login, as a NAS would send it, for tests that only need the answer: through {@code client}'s
 * {@link RadiusClient} (Message-Authenticator on, the reply's authenticator checked), as docs/testing/strategy.md
 * asks of packets in tests.
 */
final class Logins {

    private Logins() {}

    /** The code of the answer to a PAP login on {@code 127.0.0.1:port}; -1 when none comes (or it does not verify). */
    static int pap(int port, byte[] secret, String user, String password) {
        try (RadiusClient client = RadiusClient.udp("127.0.0.1", port, new String(secret, StandardCharsets.US_ASCII))
                .timeout(Duration.ofMillis(1_500))
                .retries(0)) {
            return client.pap(user, password).map(Response::code).orElse(-1);
        }
    }

    /**
     * The code of the answer to a PAP login over plain TCP (RFC 6613) to {@code 127.0.0.1:port}; -1 when none comes or
     * the server closes the connection.
     */
    static int tcp(int port, byte[] secret, String user, String password) {
        try (RadiusClient client = RadiusClient.tcp(new java.net.InetSocketAddress("127.0.0.1", port), secret)
                .timeout(Duration.ofMillis(1_500))
                .retries(0)) {
            return client.pap(user, password).map(Response::code).orElse(-1);
        }
    }

    /**
     * The code of the answer to a PAP login over RadSec (RFC 6614, the secret {@code radsec}) with the client's TLS
     * context; -1 when none comes, the server closes the connection, or it refuses the certificate.
     */
    static int radsec(int port, javax.net.ssl.SSLContext tls, String user, String password) {
        try (RadiusClient client = RadiusClient.radsec(new java.net.InetSocketAddress("127.0.0.1", port), tls)
                .timeout(Duration.ofMillis(1_500))
                .retries(0)) {
            return client.pap(user, password).map(Response::code).orElse(-1);
        } catch (java.io.UncheckedIOException e) {
            return -1; // refused: not this server's NAS, or a certificate it does not trust
        }
    }

    /** As above with the test user {@code nemo} and its password. */
    static int pap(int port, byte[] secret) {
        return pap(port, secret, "nemo", "arctangent");
    }
}

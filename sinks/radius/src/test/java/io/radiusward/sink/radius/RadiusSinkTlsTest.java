/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.radius;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.export.SinkContext;
import io.radiusward.testing.StreamResponder;
import io.radiusward.testing.TestPki;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The radius sink over RadSec (RFC 6614, ADR 0037): a home server in the test that requires a client certificate,
 * checks the name it is reached by ({@code tls.name}) and acknowledges Accounting-Requests signed with the secret
 * {@code radsec}; failover from a server that refuses connections; configuration errors.
 */
class RadiusSinkTlsTest {

    static final byte[] RADSEC = "radsec".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path dir;

    private final List<AutoCloseable> closing = new ArrayList<>();

    @AfterEach
    void close() throws Exception {
        for (AutoCloseable c : closing) {
            c.close();
        }
    }

    /**
     * The test CA's files: a server certificate for {@code radius.home.test}, a client certificate for the exporter,
     * and the home server's TLS context.
     */
    record Pki(Path ca, Path clientCert, Path clientKey, SSLContext serverTls) {}

    private Pki pki() throws Exception {
        TestPki pki = new TestPki(dir, "home");
        TestPki.Issued client = pki.client("exporter");
        return new Pki(
                pki.caPem,
                TestPki.write(
                        dir.resolve("client.pem"),
                        "CERTIFICATE",
                        client.certificate().getEncoded()),
                TestPki.write(
                        dir.resolve("client.key"),
                        "PRIVATE KEY",
                        client.keys().getPrivate().getEncoded()),
                TestPki.clientContext(pki.server, pki.ca)); // the server's key, trusting the CA's clients
    }

    private RadiusSink sink(Map<String, String> settings) throws Exception {
        Map<String, String> s = new HashMap<>(Map.of("mode", "sessions+events", "realms", "partner.example"));
        s.putAll(settings);
        RadiusSink sink = new RadiusSink();
        sink.open(new SinkContext("home", 0, s, null));
        closing.add(sink);
        return sink;
    }

    @Test
    void forwardsOverRadsecWithAClientCertificateAndFailsOver() throws Exception {
        Pki pki = pki();
        StreamResponder home = new StreamResponder(RADSEC, pki.serverTls(), 0);
        closing.add(home);
        int refused;
        try (ServerSocket probe = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            refused = probe.getLocalPort(); // closed again: connections are refused
        }
        RadiusSink sink = sink(Map.of(
                "transport",
                "tls",
                "servers",
                "127.0.0.1:" + refused + "," + home.address(),
                "timeout",
                "2s",
                "retries",
                "0",
                "tls.certificate",
                pki.clientCert().toString(),
                "tls.key",
                pki.clientKey().toString(),
                "tls.ca",
                pki.ca().toString(),
                "tls.name",
                "radius.home.test"));
        assertThat(sink.checkpointStyle())
                .isEqualTo(io.radiusward.export.AccountingSink.CheckpointStyle.IDEMPOTENT_REPLAY);

        sink.write(RadiusSinkTest.batch(
                RadiusSinkTest.event("alice@partner.example", "t-1", System.currentTimeMillis()),
                RadiusSinkTest.event("bob@other.org", "t-2", System.currentTimeMillis())));
        sink.write(RadiusSinkTest.batch( // the same connection again
                RadiusSinkTest.event("carol@partner.example", "t-3", System.currentTimeMillis())));
        assertThat(home.packets).hasSize(2);
        assertThat(sink.forwardedCount()).isEqualTo(2);
        assertThat(new String(home.packets.get(1), StandardCharsets.ISO_8859_1)).contains("carol@partner.example");
    }

    @Test
    void aServerNotNamedLikeItsCertificateIsNotTrusted() throws Exception {
        Pki pki = pki();
        StreamResponder home = new StreamResponder(RADSEC, pki.serverTls(), 0);
        closing.add(home);
        RadiusSink sink = sink(Map.of(
                "transport",
                "tls",
                "servers",
                home.address(),
                "timeout",
                "1s",
                "retries",
                "0",
                "tls.certificate",
                pki.clientCert().toString(),
                "tls.key",
                pki.clientKey().toString(),
                "tls.ca",
                pki.ca().toString(),
                "tls.name",
                "elsewhere.test"));
        assertThatThrownBy(() -> sink.write(RadiusSinkTest.batch(
                        RadiusSinkTest.event("alice@partner.example", "t-4", System.currentTimeMillis()))))
                .hasMessageContaining("no home server acknowledged");
        assertThat(home.packets).isEmpty();
    }

    @Test
    void configurationErrors() throws Exception {
        assertThatThrownBy(() -> sink(Map.of("transport", "sctp", "servers", "127.0.0.1", "secret", "s")))
                .hasMessageContaining("udp or tls");
        assertThatThrownBy(() -> sink(Map.of("servers", "127.0.0.1")))
                .hasMessageContaining("secret is required over UDP");
        Path plain = Files.writeString(
                dir.resolve("rsa.key"), "-----BEGIN RSA PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----\n");
        assertThatThrownBy(() -> io.radiusward.units.Pem.privateKey(plain)).hasMessageContaining("BEGIN PRIVATE KEY");
        assertThat(sink(Map.of("servers", "127.0.0.1", "secret", "s", "timeout", "3")))
                .as("a bare timeout means seconds")
                .isNotNull();
        assertThatThrownBy(() -> sink(Map.of("servers", "127.0.0.1", "secret", "s", "timeout", "soon")))
                .hasMessageContaining(".timeout: expected a duration");
        RadiusSink sink = sink(Map.of("servers", " 127.0.0.1 , ,", "secret", "s"));
        assertThat(sink.storedPosition())
                .as("resumes from the cluster's checkpoint")
                .isEqualTo(-1);
    }
}

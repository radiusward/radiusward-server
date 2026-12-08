/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.server.TestPki;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The load generator over long-lived streams: plain TCP (RFC 6613) and RadSec (RFC 6614), and a reconnect storm. */
class StreamLoadTest {

    private static final byte[] SECRET = "testing123".getBytes(StandardCharsets.UTF_8);

    @TempDir
    static Path dir;

    private static TestPki pki;
    private static TestPki.Issued client;

    @BeforeAll
    static void certificates() throws Exception {
        pki = new TestPki(dir, "load");
        client = pki.client("nas.load.test");
    }

    private static SSLContext serverTls() throws Exception {
        return TestPki.clientContext(pki.server, pki.ca); // a context with the server's key, trusting the CA
    }

    private static InetSocketAddress at(String address) {
        int colon = address.lastIndexOf(':');
        return new InetSocketAddress(address.substring(0, colon), Integer.parseInt(address.substring(colon + 1)));
    }

    private static LoadGenerator.Result load(StreamResponder responder, Transport transport, Duration reconnectAt)
            throws Exception {
        LoadGenerator.Settings settings = LoadGenerator.Settings.builder(List.of(at(responder.address())), SECRET)
                .nas(2)
                .sessions(50)
                .rate(300)
                .duration(Duration.ofSeconds(reconnectAt == null ? 2 : 3))
                .interim(Duration.ofSeconds(1))
                .timeout(Duration.ofSeconds(2))
                .stopAtEnd(true)
                .transport(transport)
                .reconnectAt(reconnectAt)
                .build();
        return new LoadGenerator(settings, new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))
                .run();
    }

    @Test
    void plainTcpCarriesTheLoadOnItsConnections() throws Exception {
        try (StreamResponder responder = new StreamResponder(SECRET, null, 0)) {
            LoadGenerator.Result r = load(responder, new Transport(Transport.Kind.TCP, 2, null), null);
            assertThat(r.sent()).as("100 sessions: their Starts and more").isGreaterThan(100);
            assertThat(r.acked()).isEqualTo(r.sent());
            assertThat(r.failed()).isZero();
            assertThat(responder.connections.get())
                    .as("long-lived: two connections, no more")
                    .isEqualTo(2);
        }
    }

    @Test
    void radsecCarriesTheLoadWithAClientCertificate() throws Exception {
        try (StreamResponder responder = new StreamResponder(SECRET, serverTls(), 0)) {
            Transport radsec = new Transport(Transport.Kind.RADSEC, 3, TestPki.clientContext(client, pki.ca));
            LoadGenerator.Result r = load(responder, radsec, null);
            assertThat(r.sent()).as("100 sessions: their Starts and more").isGreaterThan(100);
            assertThat(r.acked()).isEqualTo(r.sent());
            assertThat(r.failed()).isZero();
            assertThat(responder.connections.get()).isEqualTo(3);
        }
    }

    @Test
    void aReconnectStormLosesNothingAndIsTimed() throws Exception {
        try (StreamResponder responder = new StreamResponder(SECRET, serverTls(), 0)) {
            Transport radsec = new Transport(Transport.Kind.RADSEC, 4, TestPki.clientContext(client, pki.ca));
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            LoadGenerator.Settings settings = LoadGenerator.Settings.builder(List.of(at(responder.address())), SECRET)
                    .nas(2)
                    .sessions(50)
                    .rate(300)
                    .duration(Duration.ofSeconds(3))
                    .interim(Duration.ofSeconds(1))
                    .timeout(Duration.ofSeconds(2))
                    .stopAtEnd(true)
                    .transport(radsec)
                    .reconnectAt(Duration.ofSeconds(1))
                    .build();
            LoadGenerator.Result r =
                    new LoadGenerator(settings, new PrintStream(out, true, StandardCharsets.UTF_8)).run();
            assertThat(r.acked()).isEqualTo(r.sent());
            assertThat(r.failed()).isZero();
            assertThat(responder.connections.get()).as("four, then four again").isEqualTo(8);
            assertThat(out.toString(StandardCharsets.UTF_8))
                    .contains("reconnecting every connection at")
                    .contains("every connection open again after");
        }
    }

    @Test
    void aConnectionTheServerDropsIsOpenedAgainAndItsRequestsResent() throws Exception {
        try (StreamResponder responder = new StreamResponder(SECRET, null, 40)) {
            LoadGenerator.Result r = load(responder, new Transport(Transport.Kind.TCP, 1, null), null);
            assertThat(r.acked()).isEqualTo(r.sent());
            assertThat(r.failed()).isZero();
            assertThat(responder.connections.get())
                    .as("dropped once, connected again")
                    .isEqualTo(2);
        }
    }

    @Test
    @org.junit.jupiter.api.Timeout(30)
    void aServerAtItsConnectionLimitIsNotHammeredAndTheRunEnds() throws Exception {
        // one connection served, the two others closed right after accepting, as at radsec.connections
        try (StreamResponder responder = new StreamResponder(SECRET, null, 0, 1)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            LoadGenerator.Settings settings = LoadGenerator.Settings.builder(List.of(at(responder.address())), SECRET)
                    .nas(2)
                    .sessions(50)
                    .rate(300)
                    .duration(Duration.ofSeconds(3))
                    .interim(Duration.ofSeconds(1))
                    .timeout(Duration.ofSeconds(1))
                    .retries(1)
                    .stopAtEnd(true)
                    .transport(new Transport(Transport.Kind.TCP, 3, null))
                    .build();
            long started = System.nanoTime();
            LoadGenerator.Result r =
                    new LoadGenerator(settings, new PrintStream(out, true, StandardCharsets.UTF_8)).run();
            long seconds = (System.nanoTime() - started) / 1_000_000_000L;
            assertThat(seconds)
                    .as("over within its duration and the requests' last attempt, not waiting on refused streams")
                    .isLessThan(10);
            assertThat(r.acked()).as("the open connection carries the load").isGreaterThan(100);
            // backing off from 100 ms, doubling: a handful of attempts per refused stream, not thousands
            assertThat(responder.refused.get()).isBetween(2, 20);
            assertThat(out.toString(StandardCharsets.UTF_8))
                    .contains("streams dropped by the server and connected again");
        }
    }

    @Test
    void accountingAndAccessShareTheConnectionsToTheSameServer() throws Exception {
        try (StreamResponder responder = new StreamResponder(SECRET, null, 0)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            int exit = new RadClient(
                            new PrintStream(out, true, StandardCharsets.UTF_8),
                            new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))
                    .run(new String[] {
                        "load",
                        "--server",
                        responder.address(),
                        "--auth-server",
                        responder.address(),
                        "--secret",
                        "testing123",
                        "--transport",
                        "tcp",
                        "--connections",
                        "4",
                        "--nas",
                        "2",
                        "--sessions",
                        "20",
                        "--rate",
                        "100",
                        "--duration",
                        "1s",
                        "--access-rate",
                        "20",
                        "--timeout",
                        "1s",
                        "--retries",
                        "0"
                    });
            assertThat(exit).as("the responder answers accounting only").isNotZero();
            assertThat(responder.connections.get())
                    .as("--connections 4 in all: two for accounting, two for Access-Requests")
                    .isEqualTo(4);
        }
    }

    @Test
    void anAccessOnlyLoadKeepsEveryConnection() throws Exception {
        try (StreamResponder responder = new StreamResponder(SECRET, null, 0)) {
            new RadClient(
                            new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8),
                            new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))
                    .run(new String[] {
                        "load",
                        "--server",
                        responder.address(),
                        "--auth-server",
                        responder.address(),
                        "--secret",
                        "testing123",
                        "--transport",
                        "tcp",
                        "--connections",
                        "3",
                        "--sessions",
                        "0",
                        "--duration",
                        "1s",
                        "--access-rate",
                        "20",
                        "--timeout",
                        "1s",
                        "--retries",
                        "0"
                    });
            assertThat(responder.connections.get())
                    .as("--sessions 0: no accounting, all three for the Access-Requests")
                    .isEqualTo(3);
        }
    }

    @Test
    void theCommandLineTakesTheTransportAndPemFiles() throws Exception {
        Path cert = pem(
                dir.resolve("client.pem"), "CERTIFICATE", client.certificate().getEncoded());
        Path key = pem(
                dir.resolve("client.key"),
                "PRIVATE KEY",
                client.keys().getPrivate().getEncoded());
        try (StreamResponder responder = new StreamResponder(SECRET, serverTls(), 0)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            int exit = new RadClient(
                            new PrintStream(out, true, StandardCharsets.UTF_8),
                            new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))
                    .run(new String[] {
                        "load",
                        "--server",
                        responder.address(),
                        "--secret",
                        "testing123",
                        "--transport",
                        "radsec",
                        "--connections",
                        "2",
                        "--tls-cert",
                        cert.toString(),
                        "--tls-key",
                        key.toString(),
                        "--tls-ca",
                        pki.caPem.toString(),
                        "--nas",
                        "1",
                        "--sessions",
                        "20",
                        "--rate",
                        "100",
                        "--duration",
                        "1s",
                        "--interim",
                        "1s"
                    });
            assertThat(out.toString(StandardCharsets.UTF_8)).contains("failed 0");
            assertThat(exit).isZero();
        }
    }

    @Test
    void theTransportOptionsAreChecked() {
        assertThatThrownBy(() -> RadClient.transport(
                        RadClient.Options.parse(new String[] {"load", "--server", "x", "--transport", "radsec"})))
                .hasMessageContaining("needs --tls-ca");
        assertThatThrownBy(() -> RadClient.transport(
                        RadClient.Options.parse(new String[] {"load", "--server", "x", "--transport", "sctp"})))
                .hasMessageContaining("udp, tcp or radsec");
        assertThat(RadClient.transport(RadClient.Options.parse(new String[] {"load", "--server", "x"})))
                .isEqualTo(Transport.UDP);
        assertThatThrownBy(() -> new Transport(Transport.Kind.TCP, 0, null)).hasMessageContaining("connection");
    }

    private static Path pem(Path file, String type, byte[] der) throws Exception {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(der);
        return Files.writeString(file, "-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n");
    }
}

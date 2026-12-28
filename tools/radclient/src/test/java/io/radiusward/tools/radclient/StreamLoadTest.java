/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.testing.DtlsResponder;
import io.radiusward.testing.StreamResponder;
import io.radiusward.testing.TestPki;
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

/**
 * The load generator over long-lived links: plain TCP (RFC 6613), RadSec (RFC 6614), DTLS (RFC 7360), and a reconnect
 * storm.
 */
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
        return load(responder.address(), transport, reconnectAt);
    }

    private static LoadGenerator.Result load(String address, Transport transport, Duration reconnectAt)
            throws Exception {
        LoadGenerator.Settings settings = LoadGenerator.Settings.builder(List.of(at(address)), SECRET)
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
    void dtlsCarriesTheLoadOnItsAssociations() throws Exception {
        try (DtlsResponder responder =
                new DtlsResponder(SECRET, TestPki.clientContext(pki.server, pki.ca, "DTLS"), 0)) {
            Transport dtls = new Transport(Transport.Kind.DTLS, 3, TestPki.clientContext(client, pki.ca, "DTLS"));
            LoadGenerator.Result r = load(responder.address(), dtls, null);
            assertThat(r.sent()).as("100 sessions: their Starts and more").isGreaterThan(100);
            assertThat(r.acked()).isEqualTo(r.sent());
            assertThat(r.failed()).isZero();
            assertThat(r.retransmissions()).isZero();
            assertThat(responder.handshakes.get())
                    .as("long-lived: three associations, no more")
                    .isEqualTo(3);
        }
    }

    @Test
    void theRunWaitsForItsLinksToOpenSoItsFirstRequestsDoNotGoOutAsOneBurst() throws Exception {
        try (DtlsResponder responder = new DtlsResponder(SECRET, TestPki.clientContext(pki.server, pki.ca, "DTLS"), 0);
                RequestPorts<RequestPorts.Outstanding> ports = new RequestPorts<>(
                        0,
                        new Transport(Transport.Kind.DTLS, 3, TestPki.clientContext(client, pki.ca, "DTLS")),
                        List.of(at(responder.address())),
                        SECRET,
                        Duration.ofSeconds(5),
                        0,
                        false,
                        code -> true,
                        new java.util.Random(1),
                        RequestPorts.Outstanding[]::new)) {
            assertThat(responder.handshakes.get())
                    .as("nothing has answered yet")
                    .isLessThanOrEqualTo(3);
            long waited = ports.awaitOpen(Duration.ofSeconds(5));
            assertThat(waited)
                    .as("the handshakes, not the whole timeout")
                    .isLessThan(Duration.ofSeconds(5).toNanos());
            assertThat(responder.handshakes.get()).isEqualTo(3);
        }
        try (RequestPorts<RequestPorts.Outstanding> udp = new RequestPorts<>(
                1,
                List.of(new InetSocketAddress("127.0.0.1", 9)),
                SECRET,
                Duration.ofSeconds(5),
                0,
                false,
                code -> true,
                new java.util.Random(1),
                RequestPorts.Outstanding[]::new)) {
            assertThat(udp.awaitOpen(Duration.ofSeconds(5)))
                    .as("UDP has no links to wait for")
                    .isLessThan(1_000_000_000L);
        }
    }

    @Test
    void aRequestLostOverDtlsIsSentAgainOnItsAssociation() throws Exception {
        try (DtlsResponder responder =
                new DtlsResponder(SECRET, TestPki.clientContext(pki.server, pki.ca, "DTLS"), 25)) {
            Transport dtls = new Transport(Transport.Kind.DTLS, 1, TestPki.clientContext(client, pki.ca, "DTLS"));
            LoadGenerator.Settings settings = LoadGenerator.Settings.builder(List.of(at(responder.address())), SECRET)
                    .nas(2)
                    .sessions(50)
                    .rate(300)
                    .duration(Duration.ofSeconds(2))
                    .interim(Duration.ofSeconds(1))
                    .timeout(Duration.ofMillis(300))
                    .retries(3)
                    .stopAtEnd(true)
                    .transport(dtls)
                    .build();
            LoadGenerator.Result r = new LoadGenerator(
                            settings, new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))
                    .run();
            assertThat(r.retransmissions())
                    .as("every 25th request unanswered once")
                    .isPositive();
            assertThat(r.acked()).isEqualTo(r.sent());
            assertThat(r.failed()).isZero();
            assertThat(responder.handshakes.get()).as("the same association").isEqualTo(1);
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
                    .contains("every connection open again after")
                    .contains("given up before the reconnect 0, after it 0");
        }
    }

    /** Requests given up before the reconnect are not the reconnect's: a server too slow for the rate loses them anyway. */
    @Test
    void whatWasGivenUpBeforeTheReconnectIsToldFromWhatCameAfter() throws Exception {
        try (StreamResponder responder = new StreamResponder(SECRET, null, 0)) {
            responder.silent.set(true);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            LoadGenerator.Settings settings = LoadGenerator.Settings.builder(List.of(at(responder.address())), SECRET)
                    .nas(2)
                    .sessions(50)
                    .rate(100)
                    .duration(Duration.ofSeconds(3))
                    .interim(Duration.ofSeconds(1))
                    .timeout(Duration.ofMillis(300))
                    .retries(0)
                    .transport(new Transport(Transport.Kind.TCP, 2, null))
                    .reconnectAt(Duration.ofMillis(1_500))
                    .build();
            LoadGenerator.Result r =
                    new LoadGenerator(settings, new PrintStream(out, true, StandardCharsets.UTF_8)).run();
            java.util.regex.Matcher m = java.util.regex.Pattern.compile(
                            "load: given up before the reconnect (\\d+), after it (\\d+)")
                    .matcher(out.toString(StandardCharsets.UTF_8));
            assertThat(m.find()).isTrue();
            long before = Long.parseLong(m.group(1));
            long after = Long.parseLong(m.group(2));
            assertThat(before).isPositive();
            assertThat(after).isPositive();
            assertThat(before + after).isEqualTo(r.failed()).isEqualTo(r.sent());
        }
    }

    /**
     * A server that hangs, then dies: its connections break with requests in flight and are refused when opened again. With {@code retryOtherServer} the
     * requests in flight on them go to the other server once their timeout passes, as a NAS fails over; none is lost.
     */
    @Test
    void theRequestsOfAServerThatDiesGoToTheOtherServer() throws Exception {
        try (StreamResponder dies = new StreamResponder(SECRET, null, 0);
                StreamResponder stays = new StreamResponder(SECRET, null, 0)) {
            LoadGenerator.Settings settings = LoadGenerator.Settings.builder(
                            List.of(at(dies.address()), at(stays.address())), SECRET)
                    .nas(2)
                    .sessions(50)
                    .rate(300)
                    .duration(Duration.ofSeconds(4))
                    .interim(Duration.ofSeconds(1))
                    .timeout(Duration.ofMillis(500))
                    .retries(3)
                    .retryOtherServer(true)
                    .stopAtEnd(true)
                    .transport(new Transport(Transport.Kind.TCP, 1, null))
                    .build();
            Thread killer = new Thread(() -> {
                try {
                    Thread.sleep(1_500);
                    dies.silent.set(true); // it hangs: what it gets now stays unanswered
                    Thread.sleep(400);
                    dies.close(); // then dies: its connections break and are refused again
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            killer.start();
            LoadGenerator.Result r = new LoadGenerator(
                            settings, new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))
                    .run();
            killer.join();
            assertThat(r.failed())
                    .as("nothing lost: every request answered, by one server or the other")
                    .isZero();
            assertThat(r.acked()).isEqualTo(r.sent());
            assertThat(stays.received.get())
                    .as("the server that stays took the other's share")
                    .isGreaterThan(dies.received.get());
        }
    }

    /** Two servers over TCP, one connection each, a short timeout: a request goes to the other server soon. */
    private static LoadGenerator.Settings twoServers(StreamResponder a, StreamResponder b) {
        return LoadGenerator.Settings.builder(List.of(at(a.address()), at(b.address())), SECRET)
                .nas(2)
                .sessions(50)
                .rate(300)
                .duration(Duration.ofSeconds(4))
                .interim(Duration.ofSeconds(1))
                .timeout(Duration.ofMillis(500))
                .retries(3)
                .retryOtherServer(true)
                .stopAtEnd(true)
                .transport(new Transport(Transport.Kind.TCP, 1, null))
                .build();
    }

    private static LoadGenerator.Result runWith(LoadGenerator.Settings settings, Runnable meanwhile) throws Exception {
        Thread fault = new Thread(meanwhile);
        fault.start();
        LoadGenerator.Result r = new LoadGenerator(
                        settings, new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8))
                .run();
        fault.join();
        return r;
    }

    /**
     * A server that hangs and stays up: its connection stays open but answers nothing. A request that times out there
     * is never sent again on that connection; with {@code retryOtherServer} it goes to the other server.
     */
    @Test
    void theRequestsOfAServerThatHangsAreAnsweredByTheOther() throws Exception {
        try (StreamResponder hangs = new StreamResponder(SECRET, null, 0);
                StreamResponder stays = new StreamResponder(SECRET, null, 0)) {
            LoadGenerator.Result r = runWith(twoServers(hangs, stays), () -> {
                sleep(1_500);
                hangs.silent.set(true); // hangs, connection open, until the end of the run
            });
            assertThat(r.failed())
                    .as("every request answered by the server that stays")
                    .isZero();
            assertThat(r.acked()).isEqualTo(r.sent());
        }
    }

    /** Both servers die: nowhere to go, the requests wait for their own links and are given up; the run still ends. */
    @Test
    void withNoOtherServerUpTheRequestsAreGivenUpAndTheRunEnds() throws Exception {
        try (StreamResponder a = new StreamResponder(SECRET, null, 0);
                StreamResponder b = new StreamResponder(SECRET, null, 0)) {
            LoadGenerator.Result r = runWith(twoServers(a, b), () -> {
                sleep(1_500);
                a.silent.set(true);
                b.silent.set(true);
                sleep(200);
                close(a);
                close(b);
            });
            assertThat(r.failed()).as("lost: no server left to answer").isPositive();
            assertThat(r.acked() + r.failed())
                    .as("each request answered or given up")
                    .isEqualTo(r.sent());
        }
    }

    private static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void close(StreamResponder responder) {
        try {
            responder.close();
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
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
        try (DtlsResponder responder =
                new DtlsResponder(SECRET, TestPki.clientContext(pki.server, pki.ca, "DTLS"), 0)) {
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
                        "dtls",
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
            assertThat(responder.handshakes.get()).isEqualTo(2);
        }
    }

    @Test
    void theTransportOptionsAreChecked() {
        assertThatThrownBy(() -> LoadCommand.transport(
                        Options.parse(new String[] {"load", "--server", "x", "--transport", "radsec"})))
                .hasMessageContaining("needs --tls-ca");
        assertThatThrownBy(() -> LoadCommand.transport(
                        Options.parse(new String[] {"load", "--server", "x", "--transport", "sctp"})))
                .hasMessageContaining("udp, tcp, radsec or dtls");
        assertThatThrownBy(() -> LoadCommand.transport(
                        Options.parse(new String[] {"load", "--server", "x", "--transport", "dtls"})))
                .hasMessageContaining("--transport dtls needs --tls-ca");
        assertThatThrownBy(() -> new Transport(Transport.Kind.DTLS, 1, null)).hasMessageContaining("DTLS needs");
        assertThat(LoadCommand.transport(Options.parse(new String[] {"load", "--server", "x"})))
                .isEqualTo(Transport.UDP);
        assertThatThrownBy(() -> new Transport(Transport.Kind.TCP, 0, null)).hasMessageContaining("connection");
    }

    private static Path pem(Path file, String type, byte[] der) throws Exception {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(der);
        return Files.writeString(file, "-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n");
    }

    private static int radclient(ByteArrayOutputStream out, String... args) {
        return new RadClient(
                        new PrintStream(out, true, StandardCharsets.UTF_8),
                        new PrintStream(out, true, StandardCharsets.UTF_8))
                .run(args);
    }

    @Test
    void authOverRadsecWithAClientCertificateAndRadsecsOwnSecret() throws Exception {
        Path cert = pem(
                dir.resolve("auth-client.pem"),
                "CERTIFICATE",
                client.certificate().getEncoded());
        Path key = pem(
                dir.resolve("auth-client.key"),
                "PRIVATE KEY",
                client.keys().getPrivate().getEncoded());
        byte[] radsec = "radsec".getBytes(StandardCharsets.UTF_8);
        try (LoopbackResponder server = new LoopbackResponder(radsec, "s3cret", serverTls())) {
            for (String method : List.of("pap", "chap", "mschapv2")) {
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                String[] common = {
                    "auth",
                    "--server",
                    server.address(),
                    "--transport",
                    "radsec",
                    "--tls-cert",
                    cert.toString(),
                    "--tls-key",
                    key.toString(),
                    "--tls-ca",
                    pki.caPem.toString(),
                    "--user",
                    "alice",
                    "--method",
                    method,
                    "--timeout",
                    "3s",
                    "--password"
                };
                assertThat(radclient(out, concat(common, "s3cret"))).as(method).isEqualTo(RadClient.EXIT_OK);
                assertThat(out.toString(StandardCharsets.UTF_8))
                        .contains("Access-Accept")
                        .contains("Response authenticator OK");
                assertThat(radclient(new ByteArrayOutputStream(), concat(common, "wrong")))
                        .as(method + ", wrong password")
                        .isEqualTo(RadClient.EXIT_NOT_ACCEPTED);
            }
            assertThat(server.received.get())
                    .as("one request per login, nothing sent twice")
                    .isEqualTo(6);

            ByteArrayOutputStream acct = new ByteArrayOutputStream();
            assertThat(radclient(
                            acct,
                            "acct",
                            "--server",
                            server.address(),
                            "--transport",
                            "radsec",
                            "--tls-cert",
                            cert.toString(),
                            "--tls-key",
                            key.toString(),
                            "--tls-ca",
                            pki.caPem.toString(),
                            "--status",
                            "start",
                            "--session-id",
                            "radsec-1"))
                    .isEqualTo(RadClient.EXIT_OK);
            assertThat(acct.toString(StandardCharsets.UTF_8)).contains("Accounting-Response");

            ByteArrayOutputStream noCertificate = new ByteArrayOutputStream();
            assertThat(radclient(
                            noCertificate,
                            "auth",
                            "--server",
                            server.address(),
                            "--transport",
                            "radsec",
                            "--tls-ca",
                            pki.caPem.toString(),
                            "--user",
                            "alice",
                            "--password",
                            "s3cret"))
                    .as("the server requires a client certificate")
                    .isNotEqualTo(RadClient.EXIT_OK);
        }
    }

    @Test
    void authOverTcpWithTheSecretAndAServerThatDoesNotAnswer() throws Exception {
        try (LoopbackResponder server = new LoopbackResponder(SECRET, "s3cret", null)) {
            assertThat(radclient(
                            new ByteArrayOutputStream(),
                            "auth",
                            "--server",
                            server.address(),
                            "--transport",
                            "tcp",
                            "--secret",
                            "testing123",
                            "--user",
                            "alice",
                            "--password",
                            "s3cret"))
                    .isEqualTo(RadClient.EXIT_OK);
        }
        try (LoopbackResponder silent = new LoopbackResponder(SECRET, null, null)) { // ignores Access-Requests
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            assertThat(radclient(
                            out,
                            "auth",
                            "--server",
                            silent.address(),
                            "--transport",
                            "tcp",
                            "--secret",
                            "testing123",
                            "--user",
                            "alice",
                            "--password",
                            "s3cret",
                            "--timeout",
                            "300ms"))
                    .isEqualTo(RadClient.EXIT_TIMEOUT);
            assertThat(out.toString(StandardCharsets.UTF_8)).contains("No response within 300 ms over TCP");
            assertThat(silent.received.get())
                    .as("a stream is not retransmitted on")
                    .isEqualTo(1);
        }
        ByteArrayOutputStream dtls = new ByteArrayOutputStream();
        assertThat(radclient(
                        dtls,
                        "auth",
                        "--server",
                        "127.0.0.1:1",
                        "--transport",
                        "dtls",
                        "--tls-ca",
                        pki.caPem.toString(),
                        "--secret",
                        "s",
                        "--user",
                        "alice",
                        "--password",
                        "p"))
                .isEqualTo(RadClient.EXIT_USAGE);
        assertThat(dtls.toString(StandardCharsets.UTF_8)).contains("--transport dtls is for radclient load only");
    }

    private static String[] concat(String[] a, String... b) {
        String[] all = java.util.Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, all, a.length, b.length);
        return all;
    }

    /**
     * A TCP peer that reads one request and answers as {@code script} says: {@code other} (a packet with another
     * identifier, then the request echoed back, unsigned), {@code long} (a length no RADIUS packet has), {@code close}.
     */
    private static java.net.ServerSocket scripted(String script) throws Exception {
        java.net.ServerSocket server = new java.net.ServerSocket(0, 5, java.net.InetAddress.getLoopbackAddress());
        Thread t = new Thread(() -> {
            try (java.net.Socket s = server.accept()) {
                java.io.DataInputStream in = new java.io.DataInputStream(s.getInputStream());
                byte[] header = new byte[4];
                in.readFully(header);
                byte[] request = new byte[((header[2] & 0xFF) << 8) | (header[3] & 0xFF)];
                System.arraycopy(header, 0, request, 0, 4);
                in.readFully(request, 4, request.length - 4);
                java.io.OutputStream out = s.getOutputStream();
                switch (script) {
                    case "other" -> {
                        byte[] other = request.clone();
                        other[1]++;
                        out.write(other);
                        out.write(request);
                    }
                    case "long" -> out.write(new byte[] {2, request[1], (byte) 0xFF, (byte) 0xFF});
                    default -> {} // close
                }
                out.flush();
                Thread.sleep(200);
            } catch (Exception e) {
                // the test is over
            }
        });
        t.setDaemon(true);
        t.start();
        return server;
    }

    private static int tcpAuth(String address, ByteArrayOutputStream out) {
        return radclient(
                out,
                "auth",
                "--server",
                address,
                "--transport",
                "tcp",
                "--secret",
                "testing123",
                "--user",
                "alice",
                "--password",
                "s3cret",
                "--timeout",
                "2s");
    }

    @Test
    void aStreamAnswerIsTakenByItsIdentifierAndABrokenOrClosedStreamIsNoAnswer() throws Exception {
        try (java.net.ServerSocket peer = scripted("other")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            assertThat(tcpAuth("127.0.0.1:" + peer.getLocalPort(), out))
                    .as("another identifier is skipped; ours, unsigned here, is a bad response")
                    .isEqualTo(RadClient.EXIT_BAD_RESPONSE);
            assertThat(out.toString(StandardCharsets.UTF_8)).contains("Response authenticator INVALID");
        }
        try (java.net.ServerSocket peer = scripted("long")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            assertThat(tcpAuth("127.0.0.1:" + peer.getLocalPort(), out)).isEqualTo(RadClient.EXIT_TIMEOUT);
            assertThat(out.toString(StandardCharsets.UTF_8)).contains("the server sent a packet of length 65535");
        }
        try (java.net.ServerSocket peer = scripted("close")) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            assertThat(tcpAuth("127.0.0.1:" + peer.getLocalPort(), out)).isEqualTo(RadClient.EXIT_TIMEOUT);
            assertThat(out.toString(StandardCharsets.UTF_8)).contains("No response within 2000 ms over TCP");
        }
        int closed;
        try (java.net.ServerSocket gone = new java.net.ServerSocket(0)) {
            closed = gone.getLocalPort();
        }
        assertThat(tcpAuth("127.0.0.1:" + closed, new ByteArrayOutputStream()))
                .as("nobody listening: refused")
                .isEqualTo(RadClient.EXIT_TIMEOUT);
    }

    @Test
    void aServerCertificateFromAnotherCaFailsTheHandshake() throws Exception {
        TestPki stranger = new TestPki(dir, "stranger");
        try (LoopbackResponder server =
                new LoopbackResponder("radsec".getBytes(StandardCharsets.UTF_8), "s3cret", serverTls())) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            assertThat(radclient(
                            out,
                            "auth",
                            "--server",
                            server.address(),
                            "--transport",
                            "radsec",
                            "--tls-ca",
                            stranger.caPem.toString(),
                            "--user",
                            "alice",
                            "--password",
                            "s3cret"))
                    .isEqualTo(RadClient.EXIT_TIMEOUT);
            assertThat(out.toString(StandardCharsets.UTF_8)).contains("radclient:");
            assertThat(server.received.get())
                    .as("nothing sent before the handshake")
                    .isZero();
        }
    }
}

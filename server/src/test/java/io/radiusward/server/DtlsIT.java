/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.Await;
import io.radiusward.testing.TestPki;
import java.io.File;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * RADIUS over DTLS 1.2 (RFC 7360, ADR 0038) through the real RADIUS server, with the JDK's DTLS as the NAS: Access-Requests
 * and Status-Server with the secret {@code radius/dtls}, many in flight; lost handshake flights retransmitted by the
 * RADIUS server's timer; client certificates required and checked; a restarted NAS replacing its association; datagrams
 * outside DTLS and malformed packets discarded without closing; idle associations closed. Accounting over DTLS with a
 * cluster: {@code RadsecAccountingIT}; interop with radsecproxy: {@code RadsecproxyIT}.
 */
@Epic("Transports")
@Feature("DTLS")
@Link(name = "ADR 0038", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0038-dtls.md")
class DtlsIT {

    static final byte[] DTLS = "radius/dtls".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    static Path dir;

    static TestPki pki;
    static TestPki stranger;

    private RadiusServer radiusServer;

    @BeforeAll
    static void certificates() throws Exception {
        pki = new TestPki(dir, "dtls");
        stranger = new TestPki(dir, "dtls-stranger");
    }

    @AfterEach
    void stop() {
        if (radiusServer != null) {
            radiusServer.close();
        }
    }

    private int start(Map<String, String> extra) throws Exception {
        return start(extra, AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.REQUIRED));
    }

    private int start(Map<String, String> extra, NasRegistry registry) throws Exception {
        Path users = Files.writeString(dir.resolve("users"), "nemo    Cleartext-Password := \"arctangent\"\n");
        Map<String, String> settings = new HashMap<>(Map.of(
                "auth.stores",
                "local",
                "auth.store.local.type",
                "file",
                "auth.store.local.path",
                users.toString(),
                "auth.plugins.dir",
                dir.resolve("no-plugins").toString(),
                "radsec.dtls.enabled",
                "true",
                "radsec.dtls.port",
                "0",
                "radsec.certificate",
                pki.serverPem.toString(),
                "radsec.key",
                pki.serverKey.toString(),
                "radsec.ca",
                pki.caPem.toString(),
                "nas.local.dtls",
                "true"));
        settings.putAll(extra);
        Config config = Config.of(settings);
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        radiusServer = RadiusServer.builder(serverConfig(), registry)
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(config, auth))
                .radsec(RadsecConfig.from(config, "127.0.0.1"))
                .start();
        return radiusServer.dtlsPort();
    }

    private DtlsClient connect(int port, String cn) throws Exception {
        return new DtlsClient(port, TestPki.clientContext(pki.client(cn), pki.ca, "DTLS"));
    }

    private RadsecAgent agent() {
        return radiusServer.radsecAgent();
    }

    @Test
    void accessRequestsAndStatusServerOverDtls() throws Exception {
        int port = start(Map.of());
        assertThat(radiusServer.radsecPort()).as("no TCP listener").isEqualTo(-1);
        try (DtlsClient client = connect(port, "nas-1")) {
            byte[] good = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
            client.send(good);
            AuthAgentTest.assertSignedReplyTo(client.receive(), good, RadiusCode.ACCESS_ACCEPT, DTLS);

            byte[] wrong = AuthAgentTest.accessRequest(2, "wrong", true, false, DTLS);
            client.send(wrong);
            AuthAgentTest.assertSignedReplyTo(client.receive(), wrong, RadiusCode.ACCESS_REJECT, DTLS);

            client.send(AuthAgentTest.statusServer(3, true, DTLS));
            assertThat(client.receive()[0]).isEqualTo((byte) RadiusCode.ACCESS_ACCEPT);

            Map<Integer, byte[]> sent = new HashMap<>();
            for (int id = 10; id < 60; id++) {
                byte[] request = AuthAgentTest.accessRequest(id, id % 2 == 0 ? "arctangent" : "x", true, false, DTLS);
                sent.put(id, request);
                client.send(request); // all sent before any reply is read
            }
            for (int i = 0; i < 50; i++) {
                byte[] reply = client.receive();
                int id = reply[1] & 0xFF;
                AuthAgentTest.assertSignedReplyTo(
                        reply,
                        sent.remove(id),
                        id % 2 == 0 ? RadiusCode.ACCESS_ACCEPT : RadiusCode.ACCESS_REJECT,
                        DTLS);
            }
            assertThat(sent).isEmpty();
        }
        assertThat(agent().getDtls(RadsecAgent.Counter.REPLIES)).isEqualTo(53);
        assertThat(radiusServer.metrics())
                .contains("radiusward_server_dtls_total{server=\"1\",result=\"connections_accepted\"} 1")
                .contains("radiusward_server_dtls_total{server=\"1\",result=\"requests\"} 53");
        Await.until(
                Duration.ofSeconds(5),
                "agent().openAssociations() == 0",
                () -> agent().openAssociations() == 0); // close_notify ends the association
    }

    @Test
    void lostHandshakeFlightsAreRetransmittedByTheServer() throws Exception {
        int port = start(Map.of("radsec.dtls.retransmit", "300ms"));
        // the NAS loses the RADIUS server's second and third datagrams and never retransmits itself
        DatagramSocket socket = new DatagramSocket(0, InetAddress.getLoopbackAddress());
        try (DtlsClient client = new DtlsClient(
                port, TestPki.clientContext(pki.client("nas-1"), pki.ca, "DTLS"), socket, new int[] {2, 3}, false)) {
            byte[] good = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
            client.send(good);
            AuthAgentTest.assertSignedReplyTo(client.receive(), good, RadiusCode.ACCESS_ACCEPT, DTLS);
        }
        assertThat(agent().getDtls(RadsecAgent.Counter.RETRANSMISSIONS)).isPositive();
    }

    @Test
    void clientCertificatesAreRequiredAndChecked() throws Exception {
        int port = start(Map.of("nas.local.dtls.identity", "nas-1.corp.test", "radsec.dtls.retransmit", "200ms"));
        javax.net.ssl.SSLContext withoutCertificate = TestPki.clientContext(null, pki.ca, "DTLS");
        javax.net.ssl.SSLContext otherCa = TestPki.clientContext(stranger.client("nas-1"), pki.ca, "DTLS");
        assertThatThrownBy(() -> new DtlsClient(port, withoutCertificate))
                .as("no client certificate")
                .isInstanceOf(Exception.class);
        assertThatThrownBy(() -> new DtlsClient(port, otherCa))
                .as("a certificate of another CA")
                .isInstanceOf(Exception.class);
        Await.until(
                Duration.ofSeconds(5),
                "agent().getDtls(RadsecAgent.Counter.HANDSHAKES_FAILED) == 2",
                () -> agent().getDtls(RadsecAgent.Counter.HANDSHAKES_FAILED) == 2);

        try (DtlsClient other = connect(port, "nas-2.corp.test")) { // the handshake succeeds, the NAS does not
            other.send(AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS));
            assertThat(other.receive(1_000)).isNull();
        }
        assertThat(agent().getDtls(RadsecAgent.Counter.NAS_REFUSED)).isEqualTo(1);
        try (DtlsClient right = connect(port, "nas-1.corp.test")) {
            byte[] good = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
            right.send(good);
            assertThat(right.receive()[0]).isEqualTo((byte) RadiusCode.ACCESS_ACCEPT);
        }
    }

    @Test
    void reconnectsResumeTheirDtlsSession() throws Exception {
        int port = start(Map.of());
        javax.net.ssl.SSLContext nas = TestPki.clientContext(pki.client("nas-1"), pki.ca, "DTLS");
        for (int i = 0; i < 3; i++) {
            try (DtlsClient client = new DtlsClient(port, nas)) {
                byte[] good = AuthAgentTest.accessRequest(i, "arctangent", true, false, DTLS);
                client.send(good);
                AuthAgentTest.assertSignedReplyTo(client.receive(), good, RadiusCode.ACCESS_ACCEPT, DTLS);
            }
            Thread.sleep(20); // the session must be older than the next association
        }
        assertThat(agent().getDtls(RadsecAgent.Counter.HANDSHAKES_RESUMED))
                .as("the second and third association resumed")
                .isEqualTo(2);
    }

    @Test
    void expiredAndChainlessCertificatesAreRefusedAChainedOneIsNot() throws Exception {
        java.time.Instant now = java.time.Instant.now();
        int port = start(Map.of("radsec.dtls.retransmit", "200ms"));
        TestPki.Issued expired = pki.issue(
                "nas-1",
                pki.ca,
                TestPki.KeyType.EC,
                false,
                now.minus(30, java.time.temporal.ChronoUnit.DAYS),
                now.minus(1, java.time.temporal.ChronoUnit.DAYS));
        TestPki.Issued intermediate = pki.intermediate();
        TestPki.Issued chained = pki.issue(
                "nas-1",
                intermediate,
                TestPki.KeyType.RSA,
                false,
                now.minus(1, java.time.temporal.ChronoUnit.HOURS),
                now.plus(1, java.time.temporal.ChronoUnit.DAYS));
        assertThatThrownBy(() -> new DtlsClient(port, TestPki.clientContext(expired, pki.ca, "DTLS")))
                .as("expired")
                .isInstanceOf(javax.net.ssl.SSLException.class);
        assertThatThrownBy(() -> new DtlsClient(port, TestPki.clientContext(chained, pki.ca, "DTLS")))
                .as("without its intermediate")
                .isInstanceOf(javax.net.ssl.SSLException.class);
        try (DtlsClient client =
                new DtlsClient(port, TestPki.chainContext(java.util.List.of(chained, intermediate), pki.ca, "DTLS"))) {
            byte[] good = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
            client.send(good);
            AuthAgentTest.assertSignedReplyTo(client.receive(), good, RadiusCode.ACCESS_ACCEPT, DTLS);
        }
        assertThat(agent().getDtls(RadsecAgent.Counter.HANDSHAKES_FAILED)).isEqualTo(2);
    }

    @Test
    void revokedCertificatesAreRefused() throws Exception {
        TestPki.Issued good = pki.client("nas-1");
        TestPki.Issued stolen = pki.client("nas-1");
        Path crl = pki.crl(dir.resolve("dtls.crl"), stolen);
        int port = start(
                Map.of("radsec.revocation", "crl", "radsec.crl", crl.toString(), "radsec.dtls.retransmit", "200ms"));
        try (DtlsClient client = new DtlsClient(port, TestPki.clientContext(good, pki.ca, "DTLS"))) {
            byte[] request = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
            client.send(request);
            AuthAgentTest.assertSignedReplyTo(client.receive(), request, RadiusCode.ACCESS_ACCEPT, DTLS);
        }
        assertThatThrownBy(() -> new DtlsClient(port, TestPki.clientContext(stolen, pki.ca, "DTLS")))
                .as("listed in the CRL")
                .isInstanceOf(javax.net.ssl.SSLException.class);
        assertThat(agent().getDtls(RadsecAgent.Counter.HANDSHAKES_FAILED)).isEqualTo(1);
    }

    @Test
    void aRestartedNasReplacesItsAssociation() throws Exception {
        int port = start(Map.of());
        DtlsClient before = connect(port, "nas-1");
        byte[] first = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
        before.send(first);
        assertThat(before.receive()[0]).isEqualTo((byte) RadiusCode.ACCESS_ACCEPT);
        int localPort = before.localPort();
        before.abandon(); // power lost: no close_notify

        DatagramSocket same = new DatagramSocket(localPort, InetAddress.getLoopbackAddress());
        try (DtlsClient after =
                new DtlsClient(port, TestPki.clientContext(pki.client("nas-1"), pki.ca, "DTLS"), same, null, true)) {
            byte[] again = AuthAgentTest.accessRequest(2, "arctangent", true, false, DTLS);
            after.send(again);
            AuthAgentTest.assertSignedReplyTo(after.receive(), again, RadiusCode.ACCESS_ACCEPT, DTLS);
        }
        assertThat(agent().getDtls(RadsecAgent.Counter.RESTARTED)).isEqualTo(1);
    }

    /**
     * RFC 6347 §4.2.8: a ClientHello with a NAS's address and port as its source proves nothing about who sent it.
     * The association stays and answers until a handshake from there has finished.
     */
    @Test
    void aClientHelloWithANasAddressDoesNotEndItsAssociation() throws Exception {
        int port = start(Map.of("radsec.handshake.timeout", "1s"));
        try (DtlsClient client = connect(port, "nas-1")) {
            byte[] first = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
            client.send(first);
            AuthAgentTest.assertSignedReplyTo(client.receive(), first, RadiusCode.ACCESS_ACCEPT, DTLS);

            for (int i = 0; i < 3; i++) { // from its own socket: the same address and port, as a spoofed one has
                client.sendRaw(clientHello());
            }
            Await.until(
                    Duration.ofSeconds(5),
                    "a handshake started beside the association",
                    () -> agent().getDtls(RadsecAgent.Counter.CONNECTIONS_ACCEPTED) == 2);
            for (int id = 2; id < 5; id++) {
                byte[] next = AuthAgentTest.accessRequest(id, "arctangent", true, false, DTLS);
                client.send(next);
                AuthAgentTest.assertSignedReplyTo(client.receive(), next, RadiusCode.ACCESS_ACCEPT, DTLS);
            }
            assertThat(agent().getDtls(RadsecAgent.Counter.RESTARTED)).isZero();
            assertThat(agent().getDtls(RadsecAgent.Counter.CONNECTIONS_ACCEPTED))
                    .as("one handshake beside it, however many ClientHellos")
                    .isEqualTo(2);

            Await.until(
                    Duration.ofSeconds(10),
                    "the handshake nobody finished timed out",
                    () -> agent().openAssociations() == 1);
            byte[] last = AuthAgentTest.accessRequest(9, "arctangent", true, false, DTLS);
            client.send(last);
            AuthAgentTest.assertSignedReplyTo(client.receive(), last, RadiusCode.ACCESS_ACCEPT, DTLS);
            assertThat(agent().getDtls(RadsecAgent.Counter.RESTARTED)).isZero();
        }
    }

    /** With the pool full there is no room for a handshake beside the association: refused, and it stays. */
    @Test
    void aClientHelloWithANasAddressAndAFullPoolIsRefusedAndTheAssociationStays() throws Exception {
        int port = start(Map.of("radsec.dtls.associations", "1"));
        try (DtlsClient client = connect(port, "nas-1")) {
            byte[] first = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
            client.send(first);
            AuthAgentTest.assertSignedReplyTo(client.receive(), first, RadiusCode.ACCESS_ACCEPT, DTLS);
            client.sendRaw(clientHello());
            Await.until(
                    Duration.ofSeconds(5),
                    "the ClientHello refused for want of a slot",
                    () -> agent().getDtls(RadsecAgent.Counter.CONNECTIONS_REFUSED) == 1);
            byte[] next = AuthAgentTest.accessRequest(2, "arctangent", true, false, DTLS);
            client.send(next);
            AuthAgentTest.assertSignedReplyTo(client.receive(), next, RadiusCode.ACCESS_ACCEPT, DTLS);
            assertThat(agent().getDtls(RadsecAgent.Counter.RESTARTED)).isZero();
            assertThat(agent().openAssociations()).isEqualTo(1);
        }
    }

    /**
     * The association idles out while a handshake from its address is under way (the NAS lost power, came back and
     * is slow): that handshake goes on alone and becomes the association, with no second one started for the address.
     */
    @Test
    void aHandshakeBesideAnAssociationThatIdlesOutBecomesTheAssociation() throws Exception {
        int port = start(Map.of("radsec.dtls.idle.timeout", "3s"));
        DtlsClient before = connect(port, "nas-1");
        byte[] first = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
        before.send(first);
        assertThat(before.receive()[0]).isEqualTo((byte) RadiusCode.ACCESS_ACCEPT);
        int localPort = before.localPort();
        Thread.sleep(2_000); // the association is two seconds idle when the new handshake starts
        before.sendRaw(clientHello());
        Await.until(
                Duration.ofSeconds(5),
                "a handshake started beside the association",
                () -> agent().getDtls(RadsecAgent.Counter.CONNECTIONS_ACCEPTED) == 2);
        before.abandon();
        Await.until( // the timeout is counted a moment before its association is closed: wait for both
                Duration.ofSeconds(5),
                "the association idled out, the handshake beside it is still there",
                () -> agent().getDtls(RadsecAgent.Counter.TIMED_OUT) == 1 && agent().openAssociations() == 1);

        DatagramSocket same = new DatagramSocket(localPort, InetAddress.getLoopbackAddress());
        try (DtlsClient after =
                new DtlsClient(port, TestPki.clientContext(pki.client("nas-1"), pki.ca, "DTLS"), same, null, true)) {
            byte[] again = AuthAgentTest.accessRequest(2, "arctangent", true, false, DTLS);
            after.send(again);
            AuthAgentTest.assertSignedReplyTo(after.receive(), again, RadiusCode.ACCESS_ACCEPT, DTLS);
        }
        assertThat(agent().getDtls(RadsecAgent.Counter.CONNECTIONS_ACCEPTED))
                .as("the handshake under way was used: none started anew for the address")
                .isEqualTo(2);
        assertThat(agent().getDtls(RadsecAgent.Counter.RESTARTED)).isEqualTo(1);
    }

    /** A NAS is told when the server stops, so it reconnects at once instead of waiting out its own timers. */
    @Test
    void stoppingTheServerClosesItsAssociationsWithACloseNotify() throws Exception {
        int port = start(Map.of());
        try (DtlsClient client = connect(port, "nas-1")) {
            byte[] first = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
            client.send(first);
            AuthAgentTest.assertSignedReplyTo(client.receive(), first, RadiusCode.ACCESS_ACCEPT, DTLS);
            radiusServer.close();
            radiusServer = null;
            assertThat(client.receive(3_000)).isNull();
            assertThat(client.closedByServer()).as("a close_notify arrived").isTrue();
        }
    }

    /** A DTLS ClientHello as a NAS starting a handshake sends it. */
    private byte[] clientHello() throws Exception {
        javax.net.ssl.SSLEngine e =
                TestPki.clientContext(pki.client("nas-1"), pki.ca, "DTLS").createSSLEngine();
        e.setUseClientMode(true);
        e.beginHandshake();
        java.nio.ByteBuffer out = java.nio.ByteBuffer.allocate(1 << 16);
        e.wrap(java.nio.ByteBuffer.allocate(0), out);
        return java.util.Arrays.copyOf(out.array(), out.position());
    }

    @Test
    void datagramsOutsideDtlsAndMalformedPacketsAreDiscarded() throws Exception {
        int port = start(Map.of());
        try (DtlsClient client = connect(port, "nas-1")) {
            client.send(new byte[] {1, 11, 0, 3}); // a length below the header
            byte[] good = AuthAgentTest.accessRequest(4, "arctangent", true, false, DTLS);
            client.send(good);
            AuthAgentTest.assertSignedReplyTo(client.receive(), good, RadiusCode.ACCESS_ACCEPT, DTLS);
        }
        try (DatagramSocket plain = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            byte[] radius = AuthAgentTest.accessRequest(5, "arctangent", true, false, DTLS);
            plain.send(new java.net.DatagramPacket(radius, radius.length, InetAddress.getLoopbackAddress(), port));
        }
        Await.until(
                Duration.ofSeconds(5),
                "agent().getDtls(RadsecAgent.Counter.NOT_ASSOCIATED) == 1",
                () -> agent().getDtls(RadsecAgent.Counter.NOT_ASSOCIATED) == 1);
        assertThat(agent().getDtls(RadsecAgent.Counter.MALFORMED)).isEqualTo(1);
        assertThat(agent().getDtls(RadsecAgent.Counter.CONNECTIONS_ACCEPTED)).isEqualTo(1);
    }

    /** A DTLS ClientHello from a fresh loopback socket, as a NAS starting a handshake sends it. */
    private void sendClientHello(DatagramSocket from, int port) throws Exception {
        javax.net.ssl.SSLEngine e =
                TestPki.clientContext(pki.client("nas-1"), pki.ca, "DTLS").createSSLEngine();
        e.setUseClientMode(true);
        e.beginHandshake();
        java.nio.ByteBuffer out = java.nio.ByteBuffer.allocate(1 << 16);
        e.wrap(java.nio.ByteBuffer.allocate(0), out);
        from.send(new java.net.DatagramPacket(out.array(), out.position(), InetAddress.getLoopbackAddress(), port));
    }

    @Test
    void aClientHelloFromAnAddressNoEntryAllowsGetsNoState() throws Exception {
        // the only NAS entry is elsewhere, and none is identified by its certificate alone
        int port = start(
                Map.of(),
                NasRegistry.of(java.util.List.of(NasClient.builder("local", 1001)
                        .network(0x0A000001, 32)
                        .secret(AuthAgentTest.SECRET)
                        .build())));
        try (DatagramSocket stranger = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            sendClientHello(stranger, port);
            Await.until(
                    Duration.ofSeconds(5),
                    "agent().getDtls(RadsecAgent.Counter.NAS_REFUSED) == 1",
                    () -> agent().getDtls(RadsecAgent.Counter.NAS_REFUSED) == 1);
        }
        assertThat(agent().getDtls(RadsecAgent.Counter.CONNECTIONS_ACCEPTED))
                .as("no association, no engine for strangers")
                .isZero();
        assertThat(agent().openAssociations()).isZero();
    }

    @Test
    void aFullAssociationTableRefusesNewClientHellos() throws Exception {
        int port = start(Map.of("radsec.dtls.associations", "1"));
        try (DtlsClient client = connect(port, "nas-1");
                DatagramSocket second = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            byte[] good = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
            client.send(good);
            AuthAgentTest.assertSignedReplyTo(client.receive(), good, RadiusCode.ACCESS_ACCEPT, DTLS);
            sendClientHello(second, port);
            Await.until(
                    Duration.ofSeconds(5),
                    "agent().getDtls(RadsecAgent.Counter.CONNECTIONS_REFUSED) == 1",
                    () -> agent().getDtls(RadsecAgent.Counter.CONNECTIONS_REFUSED) == 1);
            assertThat(agent().openAssociations()).as("the first one stays").isEqualTo(1);
            byte[] again = AuthAgentTest.accessRequest(2, "arctangent", true, false, DTLS);
            client.send(again);
            AuthAgentTest.assertSignedReplyTo(client.receive(), again, RadiusCode.ACCESS_ACCEPT, DTLS);
        }
    }

    @Test
    void idleAssociationsAndUnfinishedHandshakesTimeOut() throws Exception {
        int port = start(Map.of("radsec.dtls.idle.timeout", "300ms", "radsec.handshake.timeout", "300ms"));
        DtlsClient client = connect(port, "nas-1");
        byte[] good = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
        client.send(good);
        assertThat(client.receive()[0]).isEqualTo((byte) RadiusCode.ACCESS_ACCEPT);
        client.abandon();
        Await.until(Duration.ofSeconds(5), "agent().openAssociations() == 0", () -> agent().openAssociations() == 0);

        // a ClientHello and nothing after it
        try (DatagramSocket half = new DatagramSocket(0, InetAddress.getLoopbackAddress())) {
            javax.net.ssl.SSLEngine e =
                    TestPki.clientContext(pki.client("nas-1"), pki.ca, "DTLS").createSSLEngine();
            e.setUseClientMode(true);
            e.beginHandshake();
            java.nio.ByteBuffer out = java.nio.ByteBuffer.allocate(1 << 16);
            e.wrap(java.nio.ByteBuffer.allocate(0), out);
            half.send(new java.net.DatagramPacket(out.array(), out.position(), InetAddress.getLoopbackAddress(), port));
            Await.until(
                    Duration.ofSeconds(5),
                    "agent().getDtls(RadsecAgent.Counter.CONNECTIONS_ACCEPTED) == 2",
                    () -> agent().getDtls(RadsecAgent.Counter.CONNECTIONS_ACCEPTED) == 2);
            Await.until(
                    Duration.ofSeconds(5), "agent().openAssociations() == 0", () -> agent().openAssociations() == 0);
        }
        assertThat(agent().getDtls(RadsecAgent.Counter.TIMED_OUT)).isEqualTo(2);
    }

    @Test
    void aNasIdentifiedByItsCertificateAlone() throws Exception {
        NasClient roaming = NasClient.builder("roaming", 3003)
                .network(0, -1)
                .secret(new byte[0])
                .messageAuthenticator(NasClient.MessageAuthenticatorPolicy.OPTIONAL)
                .build();
        int port = start(
                Map.of(
                        "nas.local.dtls",
                        "false",
                        "nas.roaming.dtls",
                        "true",
                        "nas.roaming.dtls.identity",
                        "ap.roam.test"),
                NasRegistry.of(java.util.List.of(roaming)));
        try (DtlsClient client = connect(port, "ap.roam.test")) {
            byte[] good = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
            client.send(good);
            AuthAgentTest.assertSignedReplyTo(client.receive(), good, RadiusCode.ACCESS_ACCEPT, DTLS);
        }
        try (DtlsClient other = connect(port, "ap.elsewhere.test")) {
            other.send(AuthAgentTest.accessRequest(2, "arctangent", true, false, DTLS));
            assertThat(other.receive(1_000))
                    .as("its certificate names no entry")
                    .isNull();
        }
        assertThat(agent().getDtls(RadsecAgent.Counter.NAS_REFUSED)).isEqualTo(1);
    }

    @Test
    void radsecAndDtlsTogether() throws Exception {
        int port = start(Map.of("radsec.enabled", "true", "radsec.port", "0", "nas.local.radsec", "true"));
        try (DtlsClient dtls = connect(port, "nas-1");
                RadsecClient tcp = new RadsecClient(
                        radiusServer.radsecPort(), TestPki.clientContext(pki.client("nas-1"), pki.ca), "TLSv1.3")) {
            byte[] overDtls = AuthAgentTest.accessRequest(1, "arctangent", true, false, DTLS);
            dtls.send(overDtls);
            AuthAgentTest.assertSignedReplyTo(dtls.receive(), overDtls, RadiusCode.ACCESS_ACCEPT, DTLS);
            byte[] overTcp = AuthAgentTest.accessRequest(1, "arctangent", true, false, RadsecIT.RADSEC);
            tcp.send(overTcp);
            AuthAgentTest.assertSignedReplyTo(tcp.receive(), overTcp, RadiusCode.ACCESS_ACCEPT, RadsecIT.RADSEC);
        }
    }

    private ServerConfig serverConfig() {
        ServerConfig c = UdpAgentTest.config(Duration.ZERO, 1024);
        return new ServerConfig(
                c.serverId(),
                c.listenHost(),
                0,
                c.socketReceiveBuffer(),
                c.clusterMembers(),
                c.clusterBasePort(),
                c.egressHost(),
                c.profile(),
                c.pendingCapacity(),
                c.pendingTimeout(),
                c.resubmitAfter(),
                c.responseCacheTtl(),
                c.dedicatedThreads(),
                c.idleStrategy(),
                new File(dir.toFile(), "aeron-" + System.nanoTime()).getPath(),
                c.dictionaryDir(),
                c.debugResponseDelay());
    }
}

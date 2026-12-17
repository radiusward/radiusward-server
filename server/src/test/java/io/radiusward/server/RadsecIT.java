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
import io.radiusward.client.PacketBuilder;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.Await;
import io.radiusward.testing.TestPki;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * RadSec (RFC 6614) through the real RADIUS server: Access-Requests and Status-Server over TLS 1.3 and 1.2, many requests in
 * flight on one connection, client certificates required and checked, NAS entries that do not allow RadSec,
 * malformed packets closing the connection. Accounting over RadSec with a cluster: {@code RadsecAccountingIT}.
 */
@Epic("Transports")
@Feature("RadSec")
@Link(name = "ADR 0034", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0034-radsec.md")
class RadsecIT {

    static final byte[] RADSEC = "radsec".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    static Path dir;

    static TestPki pki;
    static TestPki stranger;

    private RadiusServer radiusServer;

    @BeforeAll
    static void certificates() throws Exception {
        pki = new TestPki(dir, "radsec");
        stranger = new TestPki(dir, "stranger");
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
                "radsec.enabled",
                "true",
                "radsec.port",
                "0",
                "radsec.certificate",
                pki.serverPem.toString(),
                "radsec.key",
                pki.serverKey.toString(),
                "radsec.ca",
                pki.caPem.toString(),
                "nas.local.radsec",
                "true"));
        settings.putAll(extra);
        Config config = Config.of(settings);
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        radiusServer = RadiusServer.builder(serverConfig(), registry)
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(config, auth))
                .radsec(RadsecConfig.from(config, "127.0.0.1"))
                .start();
        return radiusServer.radsecPort();
    }

    /**
     * The deciding agent full is not a drop on a stream: the one worker blocked with 4 slots, 12,000 Access-Requests on
     * one connection fill the ring; the RadSec agent stops reading that connection (TCP holds the sender back once the
     * socket buffers are full) and
     * every request is answered once the worker goes on (RFC 6613 §2.6.1: the NAS does not resend on the connection).
     */
    @Test
    void aFullDecidingAgentHoldsTheConnectionBackInsteadOfDropping() throws Exception {
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        AccessHandler slow = context -> {
            try {
                release.await(30, java.util.concurrent.TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return AccessHandler.ACCEPT;
        };
        Config config = Config.of(Map.of(
                "radsec.enabled",
                "true",
                "radsec.port",
                "0",
                "radsec.certificate",
                pki.serverPem.toString(),
                "radsec.key",
                pki.serverKey.toString(),
                "radsec.ca",
                pki.caPem.toString(),
                "nas.local.radsec",
                "true"));
        radiusServer = RadiusServer.builder(
                        serverConfig(), AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.REQUIRED))
                .auth(new AuthConfig(true, 0, 1, 4, 4096, Duration.ofSeconds(10)))
                .handler(slow)
                .radsec(RadsecConfig.from(config, "127.0.0.1"))
                .start();
        int requests = 12_000;
        try (RadsecClient client = connect(radiusServer.radsecPort(), "nas-1", "TLSv1.3")) {
            java.util.concurrent.CompletableFuture<Void> sender =
                    java.util.concurrent.CompletableFuture.runAsync(() -> {
                        try {
                            for (int i = 0; i < requests; i++) {
                                client.send(AuthAgentTest.accessRequest(i & 0xFF, "any", true, false, RADSEC));
                            }
                        } catch (IOException e) {
                            throw new java.io.UncheckedIOException(e);
                        }
                    });
            RadsecAgent agent = radiusServer.radsecAgent();
            Await.until(
                    Duration.ofSeconds(20), "the connection paused", () -> agent.get(RadsecAgent.Counter.PAUSED) > 0);

            release.countDown();
            for (int i = 0; i < requests; i++) {
                assertThat(client.receive()[0]).isEqualTo((byte) RadiusCode.ACCESS_ACCEPT);
            }
            sender.get(10, java.util.concurrent.TimeUnit.SECONDS);
            assertThat(agent.get(RadsecAgent.Counter.REPLIES)).isEqualTo(requests);
            assertThat(agent.get(RadsecAgent.Counter.DROPPED)).isZero();
            assertThat(radiusServer.metrics())
                    .contains("radiusward_server_access_requests_total{server=\"1\",result=\"busy\"} 0");
        }
    }

    private RadsecClient connect(int port, String cn, String protocol) throws Exception {
        return new RadsecClient(port, TestPki.clientContext(pki.client(cn), pki.ca), protocol);
    }

    @Test
    void accessRequestsAndStatusServerOverTls13And12() throws Exception {
        int port = start(Map.of());
        for (String protocol : new String[] {"TLSv1.3", "TLSv1.2"}) {
            try (RadsecClient client = connect(port, "nas-1", protocol)) {
                byte[] good = AuthAgentTest.accessRequest(1, "arctangent", true, false, RADSEC);
                client.send(good);
                AuthAgentTest.assertSignedReplyTo(client.receive(), good, RadiusCode.ACCESS_ACCEPT, RADSEC);

                byte[] wrong = AuthAgentTest.accessRequest(2, "wrong", true, false, RADSEC);
                client.send(wrong);
                AuthAgentTest.assertSignedReplyTo(client.receive(), wrong, RadiusCode.ACCESS_REJECT, RADSEC);

                byte[] status = statusServer(3);
                client.send(status);
                assertThat(client.receive()[0]).isEqualTo((byte) RadiusCode.ACCESS_ACCEPT);
            }
        }
        RadsecAgent agent = radiusServer.radsecAgent();
        assertThat(agent.get(RadsecAgent.Counter.REPLIES)).isEqualTo(6);
        assertThat(radiusServer.metrics())
                .contains("radiusward_server_radsec_total{server=\"1\",result=\"connections_accepted\"} 2");
    }

    /**
     * A slow OCSP responder holds up only the handshake that waits for it: its certificate check runs on a handshake
     * thread, and the agent's thread goes on answering every other connection meanwhile.
     */
    @Test
    void aSlowOcspResponderDelaysOnlyTheHandshakeWaitingForIt() throws Exception {
        java.util.concurrent.atomic.AtomicBoolean slow = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch asked = new java.util.concurrent.CountDownLatch(1);
        com.sun.net.httpserver.HttpServer ocsp =
                com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        ocsp.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        ocsp.createContext("/", exchange -> {
            if (slow.get()) {
                asked.countDown();
                try {
                    release.await(20, java.util.concurrent.TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            exchange.sendResponseHeaders(500, -1); // no answer: soft fail lets the handshake through
            exchange.close();
        });
        ocsp.start();
        try {
            int port = start(Map.of(
                    "radsec.revocation", "ocsp",
                    "radsec.ocsp.url", "http://127.0.0.1:" + ocsp.getAddress().getPort() + "/",
                    "radsec.ocsp.timeout", "15s",
                    "radsec.revocation.soft.fail", "true",
                    "radsec.handshake.timeout", "30s"));
            try (RadsecClient first = connect(port, "nas-1", "TLSv1.3")) {
                // TLS 1.3: the client is done before the server has checked its certificate; an answer means it has
                byte[] hello = AuthAgentTest.accessRequest(200, "arctangent", true, false, RADSEC);
                first.send(hello);
                AuthAgentTest.assertSignedReplyTo(first.receive(), hello, RadiusCode.ACCESS_ACCEPT, RADSEC);
                slow.set(true);
                java.util.concurrent.CompletableFuture<RadsecClient> second =
                        java.util.concurrent.CompletableFuture.supplyAsync(() -> {
                            try {
                                return connect(port, "nas-2", "TLSv1.3");
                            } catch (Exception e) {
                                throw new java.util.concurrent.CompletionException(e);
                            }
                        });
                assertThat(asked.await(10, java.util.concurrent.TimeUnit.SECONDS))
                        .as("the second handshake asks the responder")
                        .isTrue();
                RadsecAgent agent = radiusServer.radsecAgent();
                assertThat(agent.handshakesWaiting()).isEqualTo(1);

                for (int id = 0; id < 20; id++) {
                    long sentAt = System.nanoTime();
                    byte[] request = AuthAgentTest.accessRequest(id, "arctangent", true, false, RADSEC);
                    first.send(request);
                    AuthAgentTest.assertSignedReplyTo(first.receive(), request, RadiusCode.ACCESS_ACCEPT, RADSEC);
                    assertThat(Duration.ofNanos(System.nanoTime() - sentAt))
                            .as("answered while the other handshake waits for OCSP")
                            .isLessThan(Duration.ofSeconds(2));
                }
                assertThat(agent.handshakesWaiting())
                        .as("the second handshake still waits for OCSP")
                        .isEqualTo(1);

                release.countDown();
                try (RadsecClient late = second.get(20, java.util.concurrent.TimeUnit.SECONDS)) {
                    byte[] request = AuthAgentTest.accessRequest(99, "arctangent", true, false, RADSEC);
                    late.send(request);
                    AuthAgentTest.assertSignedReplyTo(late.receive(), request, RadiusCode.ACCESS_ACCEPT, RADSEC);
                }
                assertThat(agent.handshakesWaiting()).isZero();
            }
        } finally {
            release.countDown();
            ocsp.stop(0);
        }
    }

    @Test
    void manyRequestsInFlightOnOneConnection() throws Exception {
        int port = start(Map.of());
        try (RadsecClient client = connect(port, "nas-1", "TLSv1.3")) {
            Map<Integer, byte[]> sent = new HashMap<>();
            for (int id = 0; id < 200; id++) {
                byte[] request = AuthAgentTest.accessRequest(id, id % 2 == 0 ? "arctangent" : "x", true, false, RADSEC);
                sent.put(id, request);
                client.send(request); // all written before any reply is read
            }
            for (int i = 0; i < 200; i++) {
                byte[] reply = client.receive();
                int id = reply[1] & 0xFF;
                AuthAgentTest.assertSignedReplyTo(
                        reply,
                        sent.remove(id),
                        id % 2 == 0 ? RadiusCode.ACCESS_ACCEPT : RadiusCode.ACCESS_REJECT,
                        RADSEC);
            }
            assertThat(sent).isEmpty();
        }
    }

    @Test
    void clientCertificatesAreRequiredAndChecked() throws Exception {
        int port = start(Map.of());
        assertThatThrownBy(() -> new RadsecClient(port, TestPki.clientContext(null, pki.ca), "TLSv1.2"))
                .as("no client certificate")
                .isInstanceOf(IOException.class);
        assertThatThrownBy(() ->
                        new RadsecClient(port, TestPki.clientContext(stranger.client("nas-1"), pki.ca), "TLSv1.2"))
                .as("a certificate of another CA")
                .isInstanceOf(IOException.class);
        Await.until(
                Duration.ofSeconds(5),
                "radiusServer.radsecAgent().get(RadsecAgent.Counter.HANDSHAKES_FAILED) == 2",
                () -> radiusServer.radsecAgent().get(RadsecAgent.Counter.HANDSHAKES_FAILED) == 2);
        assertThat(radiusServer.radsecAgent().openConnections()).isZero();
    }

    @Test
    void theCertificateMustNameTheNasWhenConfigured() throws Exception {
        int port = start(Map.of("nas.local.radsec.identity", "nas-1.corp.test"));
        try (RadsecClient other = connect(port, "nas-2.corp.test", "TLSv1.3")) {
            other.send(AuthAgentTest.accessRequest(1, "arctangent", true, false, RADSEC));
            assertThat(other.closedByServer()).isTrue();
        }
        try (RadsecClient right = connect(port, "nas-1.corp.test", "TLSv1.3")) {
            byte[] good = AuthAgentTest.accessRequest(1, "arctangent", true, false, RADSEC);
            right.send(good);
            assertThat(right.receive()[0]).isEqualTo((byte) RadiusCode.ACCESS_ACCEPT);
        }
        assertThat(radiusServer.radsecAgent().get(RadsecAgent.Counter.NAS_REFUSED))
                .isEqualTo(1);
    }

    @Test
    void aNasEntryWithoutRadsecIsRefused() throws Exception {
        NasClient local = AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.REQUIRED)
                .clients()
                .iterator()
                .next();
        NasClient other = NasClient.builder("other", 2002)
                .network(0x0A000000, 8)
                .secret(RADSEC)
                .messageAuthenticator(NasClient.MessageAuthenticatorPolicy.OPTIONAL)
                .build();
        int port = start(
                Map.of("nas.local.radsec", "false", "nas.other.radsec", "true"),
                NasRegistry.of(java.util.List.of(local, other)));
        try (RadsecClient client = connect(port, "nas-1", "TLSv1.3")) {
            client.send(AuthAgentTest.accessRequest(1, "arctangent", true, false, RADSEC));
            assertThat(client.closedByServer()).isTrue();
        }
    }

    @Test
    void aNasIdentifiedByItsCertificateAlone() throws Exception {
        NasClient roaming = NasClient.builder("roaming", 3003)
                .network(0, -1)
                .secret(new byte[0])
                .messageAuthenticator(NasClient.MessageAuthenticatorPolicy.OPTIONAL)
                .build();
        NasRegistry registry = NasRegistry.of(java.util.List.of(roaming));
        assertThat(registry.lookup(java.net.InetAddress.getLoopbackAddress()))
                .as("never found by address")
                .isNull();
        int port = start(
                Map.of(
                        "nas.local.radsec",
                        "false",
                        "nas.roaming.radsec",
                        "true",
                        "nas.roaming.radsec.identity",
                        "wlc.roaming.test"),
                registry);
        try (RadsecClient client = connect(port, "wlc.roaming.test", "TLSv1.3")) {
            byte[] good = AuthAgentTest.accessRequest(1, "arctangent", true, false, RADSEC);
            client.send(good);
            AuthAgentTest.assertSignedReplyTo(client.receive(), good, RadiusCode.ACCESS_ACCEPT, RADSEC);
        }
        try (RadsecClient other = connect(port, "wlc.elsewhere.test", "TLSv1.3")) {
            other.send(AuthAgentTest.accessRequest(1, "arctangent", true, false, RADSEC));
            assertThat(other.closedByServer()).isTrue();
        }
    }

    @Test
    void reconnectsResumeTheirTlsSession() throws Exception {
        int port = start(Map.of());
        for (String protocol : new String[] {"TLSv1.2", "TLSv1.3"}) {
            javax.net.ssl.SSLContext context = TestPki.clientContext(pki.client("nas-1"), pki.ca);
            long before = radiusServer.radsecAgent().get(RadsecAgent.Counter.HANDSHAKES_RESUMED);
            for (int i = 0; i < 3; i++) {
                try (RadsecClient client = new RadsecClient(port, context, protocol)) {
                    byte[] good = AuthAgentTest.accessRequest(i, "arctangent", true, false, RADSEC);
                    client.send(good);
                    assertThat(client.receive()[0]).isEqualTo((byte) RadiusCode.ACCESS_ACCEPT);
                }
                Thread.sleep(20); // the session's creation time must be older than the next accept
            }
            assertThat(radiusServer.radsecAgent().get(RadsecAgent.Counter.HANDSHAKES_RESUMED) - before)
                    .as(protocol + ": the second and third connection resumed")
                    .isEqualTo(2);
        }
    }

    private static final java.time.Instant NOW = java.time.Instant.now();
    private static final java.time.Instant HOUR_AGO = NOW.minus(1, java.time.temporal.ChronoUnit.HOURS);
    private static final java.time.Instant TOMORROW = NOW.plus(1, java.time.temporal.ChronoUnit.DAYS);

    /** An Access-Request over a new connection; refused handshakes throw, as a NAS sees them. */
    private static void accepted(int port, javax.net.ssl.SSLContext context, String protocol) throws Exception {
        try (RadsecClient client = new RadsecClient(port, context, protocol)) {
            byte[] request = AuthAgentTest.accessRequest(7, "arctangent", true, false, RADSEC);
            client.send(request);
            AuthAgentTest.assertSignedReplyTo(client.receive(), request, RadiusCode.ACCESS_ACCEPT, RADSEC);
        }
    }

    private void failedHandshakes(long count) {
        Await.until(
                Duration.ofSeconds(5),
                count + " failed handshakes",
                () -> radiusServer.radsecAgent().get(RadsecAgent.Counter.HANDSHAKES_FAILED) == count);
    }

    @Test
    void rsaKeysAndAnIntermediateCaOnBothSides() throws Exception {
        TestPki.Issued intermediate = pki.intermediate();
        TestPki.Issued server =
                pki.issue("radius.radsec.test", intermediate, TestPki.KeyType.RSA, true, HOUR_AGO, TOMORROW);
        int port = start(Map.of(
                "radsec.certificate",
                        TestPki.writeChain(dir.resolve("rsa-chain.pem"), server, intermediate)
                                .toString(),
                "radsec.key",
                        TestPki.writeKey(dir.resolve("rsa-chain.key"), server).toString()));
        TestPki.Issued nas = pki.issue("nas-1", intermediate, TestPki.KeyType.RSA, false, HOUR_AGO, TOMORROW);
        for (String protocol : new String[] {"TLSv1.2", "TLSv1.3"}) {
            accepted(port, TestPki.chainContext(List.of(nas, intermediate), pki.ca, "TLS"), protocol);
        }
        assertThatThrownBy(() -> accepted(port, TestPki.clientContext(nas, pki.ca), "TLSv1.2"))
                .as("a NAS that leaves out its intermediate does not chain to radsec.ca")
                .isInstanceOf(IOException.class);
        failedHandshakes(1);
    }

    @Test
    void certificatesOutsideTheirValidityAreRefused() throws Exception {
        int port = start(Map.of());
        TestPki.Issued expired = pki.issue(
                "nas-1",
                pki.ca,
                TestPki.KeyType.EC,
                false,
                NOW.minus(30, java.time.temporal.ChronoUnit.DAYS),
                NOW.minus(1, java.time.temporal.ChronoUnit.DAYS));
        TestPki.Issued notYet = pki.issue(
                "nas-1", pki.ca, TestPki.KeyType.EC, false, TOMORROW, NOW.plus(30, java.time.temporal.ChronoUnit.DAYS));
        assertThatThrownBy(() -> accepted(port, TestPki.clientContext(expired, pki.ca), "TLSv1.2"))
                .as("expired")
                .isInstanceOf(IOException.class);
        assertThatThrownBy(() -> accepted(port, TestPki.clientContext(notYet, pki.ca), "TLSv1.2"))
                .as("not valid yet")
                .isInstanceOf(IOException.class);
        failedHandshakes(2);
    }

    @Test
    void revokedCertificatesAreRefusedByCrlAndOcsp() throws Exception {
        TestPki.Issued good = pki.client("nas-1");
        TestPki.Issued stolen = pki.client("nas-1");
        Path crl = pki.crl(dir.resolve("radsec.crl"), stolen);
        int port = start(Map.of("radsec.revocation", "crl", "radsec.crl", crl.toString()));
        accepted(port, TestPki.clientContext(good, pki.ca), "TLSv1.2");
        assertThatThrownBy(() -> accepted(port, TestPki.clientContext(stolen, pki.ca), "TLSv1.2"))
                .as("listed in the CRL")
                .isInstanceOf(IOException.class);
        failedHandshakes(1);
        radiusServer.close();
        radiusServer = null;

        com.sun.net.httpserver.HttpServer responder =
                pki.ocspResponder(java.util.Set.of(stolen.certificate().getSerialNumber()));
        try {
            int ocspPort = start(Map.of(
                    "radsec.revocation",
                    "ocsp",
                    "radsec.ocsp.url",
                    "http://127.0.0.1:" + responder.getAddress().getPort() + "/"));
            accepted(ocspPort, TestPki.clientContext(good, pki.ca), "TLSv1.2");
            assertThatThrownBy(() -> accepted(ocspPort, TestPki.clientContext(stolen, pki.ca), "TLSv1.2"))
                    .as("revoked by the OCSP responder")
                    .isInstanceOf(IOException.class);
            failedHandshakes(1);
        } finally {
            responder.stop(0);
        }
    }

    @Test
    void theServerCertificateIsReloadedWhenItsFilesChange() throws Exception {
        Path chain = dir.resolve("reloaded.pem");
        Path key = dir.resolve("reloaded.key");
        Files.copy(pki.serverPem, chain, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        Files.copy(pki.serverKey, key, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        int port = start(
                Map.of("radsec.certificate", chain.toString(), "radsec.key", key.toString(), "radsec.reload", "100ms"));
        accepted(port, TestPki.clientContext(pki.client("nas-1"), pki.ca), "TLSv1.3");

        TestPki renewed = new TestPki(dir, "renewed-radsec");
        Files.copy(renewed.serverPem, chain, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        Files.copy(renewed.serverKey, key, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        java.nio.file.attribute.FileTime later =
                java.nio.file.attribute.FileTime.fromMillis(System.currentTimeMillis() + 10_000);
        Files.setLastModifiedTime(chain, later);
        Files.setLastModifiedTime(key, later);
        javax.net.ssl.SSLContext trustsTheRenewed = TestPki.clientContext(pki.client("nas-1"), renewed.ca);
        Await.until(
                Duration.ofSeconds(10),
                "the renewed certificate served",
                () -> { // a connection makes it look
                    try {
                        accepted(port, trustsTheRenewed, "TLSv1.3");
                        return true;
                    } catch (Exception | AssertionError e) {
                        return false; // still the old certificate: its CA is not the renewed one's
                    }
                });
        accepted(port, TestPki.clientContext(pki.client("nas-1"), renewed.ca), "TLSv1.3");
        assertThat(radiusServer.metrics())
                .as("the renewed certificate is served without a restart")
                .contains(
                        "radiusward_server_radsec_tls_reloads_total{server=\"1\",use=\"radsec\",result=\"loaded\"} 1");
    }

    @Test
    void connectionsBeyondTheLimitAreRefusedUntilOneCloses() throws Exception {
        int port = start(Map.of("radsec.connections", "1"));
        javax.net.ssl.SSLContext nas = TestPki.clientContext(pki.client("nas-1"), pki.ca);
        try (RadsecClient first = new RadsecClient(port, nas, "TLSv1.3")) {
            byte[] request = AuthAgentTest.accessRequest(1, "arctangent", true, false, RADSEC);
            first.send(request);
            AuthAgentTest.assertSignedReplyTo(first.receive(), request, RadiusCode.ACCESS_ACCEPT, RADSEC);
            assertThatThrownBy(() -> accepted(port, nas, "TLSv1.3"))
                    .as("the one slot is taken: the second connection is closed at once")
                    .isInstanceOf(IOException.class);
            assertThat(radiusServer.radsecAgent().get(RadsecAgent.Counter.CONNECTIONS_REFUSED))
                    .isEqualTo(1);
        }
        Await.until(
                Duration.ofSeconds(5),
                "the first connection's slot is free",
                () -> radiusServer.radsecAgent().openConnections() == 0);
        accepted(port, nas, "TLSv1.3");
    }

    @Test
    void aTlsVersionThatIsNotEnabledIsRefused() throws Exception {
        int port = start(Map.of("radsec.versions", "TLSv1.3"));
        javax.net.ssl.SSLContext nas = TestPki.clientContext(pki.client("nas-1"), pki.ca);
        accepted(port, nas, "TLSv1.3");
        assertThatThrownBy(() -> accepted(port, nas, "TLSv1.2")).isInstanceOf(IOException.class);
        failedHandshakes(1);
    }

    @Test
    void expiredSessionsAreNotResumed() throws Exception {
        int port = start(Map.of("radsec.session.timeout", "1s"));
        javax.net.ssl.SSLContext context = TestPki.clientContext(pki.client("nas-1"), pki.ca);
        for (int i = 0; i < 2; i++) {
            try (RadsecClient client = new RadsecClient(port, context, "TLSv1.2")) {
                client.send(AuthAgentTest.accessRequest(i, "arctangent", true, false, RADSEC));
                assertThat(client.receive()[0]).isEqualTo((byte) RadiusCode.ACCESS_ACCEPT);
            }
            Thread.sleep(2_100);
        }
        assertThat(radiusServer.radsecAgent().get(RadsecAgent.Counter.HANDSHAKES_RESUMED))
                .as("the certificate is checked again after radsec.session.timeout")
                .isZero();
    }

    @Test
    void malformedPacketsCloseTheConnectionOthersAreIgnored() throws Exception {
        int port = start(Map.of());
        try (RadsecClient client = connect(port, "nas-1", "TLSv1.3")) {
            byte[] disconnect = AuthAgentTest.accessRequest(9, "arctangent", true, false, RADSEC);
            disconnect[0] = 40; // Disconnect-Request: not ours to answer, the connection stays
            client.send(disconnect);
            byte[] good = AuthAgentTest.accessRequest(10, "arctangent", true, false, RADSEC);
            client.send(good);
            assertThat(client.receive()[1]).isEqualTo((byte) 10);

            client.send(new byte[] {1, 11, 0, 3}); // a length below the header
            assertThat(client.closedByServer()).isTrue();
        }
        assertThat(radiusServer.radsecAgent().get(RadsecAgent.Counter.NOT_HANDLED))
                .isEqualTo(1);
        assertThat(radiusServer.radsecAgent().get(RadsecAgent.Counter.MALFORMED))
                .isEqualTo(1);
    }

    @Test
    void handshakesThatNeverFinishTimeOut() throws Exception {
        int port = start(Map.of("radsec.handshake.timeout", "200ms"));
        try (java.net.Socket silent = new java.net.Socket("127.0.0.1", port)) {
            silent.setSoTimeout(3_000);
            byte[] rest = silent.getInputStream().readAllBytes(); // until the RADIUS server closes it
            assertThat(rest.length).as("at most a TLS alert before the end").isLessThan(64);
        }
        assertThat(radiusServer.radsecAgent().get(RadsecAgent.Counter.TIMED_OUT))
                .isEqualTo(1);
    }

    static byte[] statusServer(int identifier) {
        return PacketBuilder.statusServer(identifier)
                .messageAuthenticator()
                .secret(RADSEC)
                .build();
    }

    static ServerConfig serverConfig() {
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

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.client.PacketBuilder;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.server.AuthConfig;
import io.radiusward.server.DtlsClient;
import io.radiusward.server.RadiusServer;
import io.radiusward.server.RadsecClient;
import io.radiusward.server.RadsecConfig;
import io.radiusward.server.TestPki;
import io.radiusward.tools.admin.AdminClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Map;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Accounting over RadSec (ADR 0034), DTLS (ADR 0038) and plain TCP (ADR 0045) with 3 cluster members: answered only after the commit, signed
 * with the secret of the transport, and the same event later over another transport from the same NAS entry is a
 * duplicate — one NAS, one set of keys, whichever transport it uses.
 */
@Epic("Transports")
@Feature("Accounting over RadSec, DTLS and TCP")
@Link(name = "ADR 0034", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0034-radsec.md")
@Link(name = "ADR 0038", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0038-dtls.md")
@Link(
        name = "ADR 0045",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0045-radius-over-tcp.md")
class RadsecAccountingIT {

    static final byte[] RADSEC = "radsec".getBytes(StandardCharsets.US_ASCII);
    static final byte[] DTLS = "radius/dtls".getBytes(StandardCharsets.US_ASCII);
    static final byte[] UDP_SECRET = LocalCluster.SECRET.getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path dir;

    private LocalCluster cluster;

    @AfterEach
    void close() {
        if (cluster != null) {
            cluster.close();
        }
    }

    @Test
    void accountingOverRadsecIsCommittedAndDeduplicatedWithUdp() throws Exception {
        TestPki pki = new TestPki(dir, "radsec");
        cluster = LocalCluster.start(dir.toFile(), 3, 0);
        cluster.awaitLeader();
        RadsecConfig radsec = RadsecConfig.from(
                Config.of(Map.of(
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
                        "nas." + LocalCluster.NAS_NAME + ".radsec",
                        "true")),
                "127.0.0.1");
        RadiusServer radiusServer = cluster.startServer(
                1, LocalCluster.freePort(), LocalCluster.registry(), AuthConfig.DISABLED, d -> null, radsec);
        cluster.awaitServersConnected();

        try (RadsecClient nas = new RadsecClient(
                radiusServer.radsecPort(), TestPki.clientContext(pki.client("nas"), pki.ca), "TLSv1.3")) {
            byte[] start = request(1, 1, "rs-1", 0, RADSEC);
            nas.send(start);
            assertResponse(nas.receive(), start, RADSEC);
            byte[] interim = request(2, 3, "rs-1", 60, RADSEC);
            nas.send(interim);
            assertResponse(nas.receive(), interim, RADSEC);

            byte[] status = statusServer(3, RADSEC);
            nas.send(status);
            assertResponse(nas.receive(), status, RADSEC);
        }

        FakeNas udp = new FakeNas();
        try {
            byte[] sameStart = request(7, 1, "rs-1", 0, UDP_SECRET);
            udp.ack(radiusServer.radiusPort(), sameStart); // verified with the UDP secret
        } finally {
            udp.close();
        }
        try (AdminClient admin = cluster.admin()) {
            AdminClient.State state = admin.state();
            assertThat(state.applied()).as("Start and Interim").isEqualTo(2);
            assertThat(state.duplicates()).as("the Start again, over UDP").isEqualTo(1);
        }
    }

    /**
     * The load generator over RadSec against the real agent (P1a of the TACACS+ plan): long-lived connections with a
     * client certificate carry Starts, Interims and Stops, a reconnect storm in the middle closes and reopens every
     * connection at once, and every request is answered.
     */
    @Test
    void theLoadGeneratorCarriesAccountingOverRadsecThroughAReconnectStorm() throws Exception {
        TestPki pki = new TestPki(dir, "radsec-load");
        cluster = LocalCluster.start(dir.toFile(), 3, 0);
        cluster.awaitLeader();
        RadsecConfig radsec = RadsecConfig.from(
                Config.of(Map.of(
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
                        "nas." + LocalCluster.NAS_NAME + ".radsec",
                        "true")),
                "127.0.0.1");
        RadiusServer radiusServer = cluster.startServer(
                1, LocalCluster.freePort(), LocalCluster.registry(), AuthConfig.DISABLED, d -> null, radsec);
        cluster.awaitServersConnected();

        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        io.radiusward.tools.radclient.LoadGenerator.Settings settings =
                io.radiusward.tools.radclient.LoadGenerator.Settings.builder(
                                java.util.List.of(
                                        new java.net.InetSocketAddress("127.0.0.1", radiusServer.radsecPort())),
                                RADSEC)
                        .nas(2)
                        .sessions(50)
                        .rate(200)
                        .duration(java.time.Duration.ofSeconds(4))
                        .interim(java.time.Duration.ofSeconds(1))
                        .timeout(java.time.Duration.ofSeconds(3))
                        .stopAtEnd(true)
                        .transport(new io.radiusward.tools.radclient.Transport(
                                io.radiusward.tools.radclient.Transport.Kind.RADSEC,
                                3,
                                TestPki.clientContext(pki.client("nas"), pki.ca)))
                        .reconnectAt(java.time.Duration.ofSeconds(2))
                        .build();
        io.radiusward.tools.radclient.LoadGenerator.Result result = new io.radiusward.tools.radclient.LoadGenerator(
                        settings, new java.io.PrintStream(out, true, StandardCharsets.UTF_8))
                .run();
        assertThat(result.sent()).isGreaterThan(100);
        assertThat(result.acked()).as(out.toString(StandardCharsets.UTF_8)).isEqualTo(result.sent());
        assertThat(result.failed()).isZero();
        assertThat(out.toString(StandardCharsets.UTF_8)).contains("every connection open again after");
        try (AdminClient admin = cluster.admin()) {
            assertThat(admin.state().applied())
                    .as("100 sessions: Starts and Stops at least")
                    .isGreaterThanOrEqualTo(200);
        }
    }

    static void assertResponse(byte[] response, byte[] request, byte[] secret) {
        RadiusPacket view = new RadiusPacket();
        view.wrap(new UnsafeBuffer(response), 0, response.length);
        assertThat(view.code()).isEqualTo(RadiusCode.ACCOUNTING_RESPONSE);
        assertThat(view.identifier()).isEqualTo(request[1] & 0xFF);
        assertThat(new RadiusAuthenticator().verifyResponse(view, new UnsafeBuffer(request), 4, secret))
                .isTrue();
    }

    static byte[] request(int id, int status, String sessionId, long sessionTime, byte[] secret) {
        return AccountingRequest.of(id, status)
                .session(sessionId)
                .sessionTime(sessionTime)
                .secret(secret)
                .build();
    }

    @Test
    void accountingOverDtlsRadsecAndUdpIsOneSetOfSessions() throws Exception {
        TestPki pki = new TestPki(dir, "dtls");
        cluster = LocalCluster.start(dir.toFile(), 3, 0);
        cluster.awaitLeader();
        RadsecConfig radsec = RadsecConfig.from(
                Config.of(Map.ofEntries(
                        Map.entry("radsec.enabled", "true"),
                        Map.entry("radsec.port", "0"),
                        Map.entry("radsec.dtls.enabled", "true"),
                        Map.entry("radsec.dtls.port", "0"),
                        Map.entry("radsec.certificate", pki.serverPem.toString()),
                        Map.entry("radsec.key", pki.serverKey.toString()),
                        Map.entry("radsec.ca", pki.caPem.toString()),
                        Map.entry("nas." + LocalCluster.NAS_NAME + ".radsec", "true"),
                        Map.entry("nas." + LocalCluster.NAS_NAME + ".dtls", "true"),
                        Map.entry("radius.tcp.enabled", "true"),
                        Map.entry("radius.tcp.auth.port", "0"),
                        Map.entry("radius.tcp.acct.port", "0"),
                        Map.entry("nas." + LocalCluster.NAS_NAME + ".tcp", "true"))),
                "127.0.0.1");
        RadiusServer radiusServer = cluster.startServer(
                1, LocalCluster.freePort(), LocalCluster.registry(), AuthConfig.DISABLED, d -> null, radsec);
        cluster.awaitServersConnected();

        try (DtlsClient nas =
                new DtlsClient(radiusServer.dtlsPort(), TestPki.clientContext(pki.client("nas"), pki.ca, "DTLS"))) {
            byte[] start = request(1, 1, "dt-1", 0, DTLS);
            nas.send(start);
            assertResponse(nas.receive(), start, DTLS);
            byte[] status = statusServer(2, DTLS);
            nas.send(status);
            assertResponse(nas.receive(), status, DTLS);
        }
        try (RadsecClient nas = new RadsecClient(
                radiusServer.radsecPort(), TestPki.clientContext(pki.client("nas"), pki.ca), "TLSv1.3")) {
            byte[] interim = request(3, 3, "dt-1", 60, RADSEC);
            nas.send(interim);
            assertResponse(nas.receive(), interim, RADSEC);
        }
        try (java.net.Socket tcp = new java.net.Socket("127.0.0.1", radiusServer.tcpPort(false))) {
            tcp.setSoTimeout(5_000);
            byte[] interim = request(4, 3, "dt-1", 120, UDP_SECRET); // plain TCP: the NAS entry's own secret
            tcp.getOutputStream().write(interim);
            byte[] answer = new byte[20];
            new java.io.DataInputStream(tcp.getInputStream()).readFully(answer);
            assertResponse(answer, interim, UDP_SECRET);
        }
        FakeNas udp = new FakeNas();
        try {
            udp.ack(radiusServer.radiusPort(), request(7, 1, "dt-1", 0, UDP_SECRET));
        } finally {
            udp.close();
        }
        try (AdminClient admin = cluster.admin()) {
            AdminClient.State state = admin.state();
            assertThat(state.applied())
                    .as("Start over DTLS, Interims over RadSec and plain TCP")
                    .isEqualTo(3);
            assertThat(state.duplicates()).as("the Start again, over UDP").isEqualTo(1);
            assertThat(state.active()).isEqualTo(1);
        }
    }

    static byte[] statusServer(int id, byte[] secret) {
        return PacketBuilder.statusServer(id)
                .messageAuthenticator()
                .secret(secret)
                .build();
    }
}

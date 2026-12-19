/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.common.config.Config;
import io.radiusward.server.TacacsAgent.Counter;
import io.radiusward.tacacs.codec.AcctReply;
import io.radiusward.tacacs.codec.AuthenReply;
import io.radiusward.tacacs.codec.AuthorResponse;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsPacket;
import io.radiusward.tacacs.codec.TacacsStatus;
import io.radiusward.testing.Await;
import io.radiusward.testing.TestPki;
import java.io.IOException;
import java.net.Socket;
import java.nio.ByteOrder;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The TACACS+ agent through the real RADIUS server (ADR 0070, T3): devices over TLS 1.3 (RFC 9887) and plain TCP with
 * a key (RFC 8907), bound to their NAS entries; every packet checked whole, malformed ones closing the connection;
 * single-connection mode; connection limits and timeouts. Until the services are decided, every request is answered
 * with its service's ERROR status.
 */
@Epic("Transports")
@Feature("TACACS+")
@Link(name = "ADR 0070", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0070-tacacs-plus.md")
class TacacsIT {

    private static final String KEY = "tac_plus_key";
    private static final String REMOVE = "<remove>";

    @TempDir
    static Path dir;

    static TestPki pki;
    static TestPki stranger;

    private RadiusServer radiusServer;
    private TacacsAgent agent;

    @BeforeAll
    static void certificates() throws Exception {
        pki = new TestPki(dir, "tacacs");
        stranger = new TestPki(dir, "tacacs-stranger");
    }

    @AfterEach
    void stop() {
        if (radiusServer != null) {
            radiusServer.close();
        }
    }

    /** A server whose one device, {@code local} at 127.0.0.1, may use TLS and plain TACACS+; {@code extra} on top. */
    private void start(Map<String, String> extra) {
        Map<String, String> settings = new HashMap<>(Map.ofEntries(
                Map.entry("tacacs.enabled", "true"),
                Map.entry("tacacs.tls.port", "0"),
                Map.entry("tacacs.plain.port", "0"),
                Map.entry("tacacs.tls.certificate", pki.serverPem.toString()),
                Map.entry("tacacs.tls.key", pki.serverKey.toString()),
                Map.entry("tacacs.tls.ca", pki.caPem.toString()),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "radius-secret"),
                Map.entry("nas.local.tacacs", "true"),
                Map.entry("nas.local.tacacs.key", KEY),
                // no cluster here: an accounting record gets ERROR once this has passed
                Map.entry("tacacs.auth.timeout", "500ms")));
        extra.forEach((k, v) -> {
            if (v.equals(REMOVE)) {
                settings.remove(k);
            } else {
                settings.put(k, v);
            }
        });
        Config config = Config.of(settings);
        radiusServer = RadiusServer.builder(
                        UdpAgentTest.config(
                                Duration.ZERO,
                                1024,
                                dir.resolve("aeron-" + System.nanoTime()).toString()),
                        NasRegistry.from(config))
                .tacacs(TacacsConfig.from(config, "127.0.0.1"))
                .start();
        agent = radiusServer.tacacsAgent();
    }

    private TacacsTestClient tls(String commonName) throws Exception {
        return TacacsTestClient.tls(
                radiusServer.tacacsPort(true), TestPki.clientContext(pki.client(commonName), pki.ca, "TLSv1.3"));
    }

    private TacacsTestClient plain() throws IOException {
        return TacacsTestClient.plain(radiusServer.tacacsPort(false), KEY);
    }

    /** The header of a reply, checked against the request it answers. */
    private static TacacsPacket reply(byte[] packet, int type, int session, int flags) {
        assertThat(packet).as("a reply").isNotNull();
        TacacsPacket p = new TacacsPacket();
        assertThat(p.wrapReply(new UnsafeBuffer(packet), 0, packet.length, 1 << 16))
                .isEqualTo(TacacsStatus.OK);
        assertThat(p.type()).isEqualTo(type);
        assertThat(p.sequenceNumber()).isEqualTo(2);
        assertThat(p.sessionId()).isEqualTo(session);
        assertThat(p.flags()).isEqualTo(flags);
        return p;
    }

    private static int authenStatus(byte[] packet, TacacsPacket p) {
        AuthenReply r = new AuthenReply();
        assertThat(r.wrap(new UnsafeBuffer(packet), p.bodyOffset(), p.bodyLength()))
                .isEqualTo(TacacsStatus.OK);
        assertThat(new UnsafeBuffer(packet)
                        .getStringWithoutLengthAscii(r.serverMessageOffset(), r.serverMessageLength()))
                .isEqualTo("TACACS+ authentication is not available");
        return r.status();
    }

    @Test
    void aDeviceOverTlsIsAnsweredInClearAndTheConnectionClosedAfterItsSession() throws Exception {
        start(Map.of());
        try (TacacsTestClient device = tls("nas-1")) {
            device.send(device.authenStart(0x1001, 0, "alice"));
            byte[] answer = device.receive();
            TacacsPacket p = reply(answer, Tacacs.TYPE_AUTHENTICATION, 0x1001, Tacacs.FLAG_UNENCRYPTED);
            assertThat(p.minorVersion()).as("the request's minor version").isEqualTo(Tacacs.MINOR_VERSION_ONE);
            assertThat(authenStatus(answer, p)).isEqualTo(Tacacs.AUTHEN_STATUS_ERROR);
            assertThat(device.closedByServer())
                    .as("no single-connection mode: one session")
                    .isTrue();
        }
        assertThat(agent.get(true, Counter.AUTHENTICATION)).isEqualTo(1);
        assertThat(agent.get(true, Counter.REPLIES)).isEqualTo(1);
        assertThat(agent.get(true, Counter.BAD_VERSION)).isZero();
        Await.until(Duration.ofSeconds(5), "the connection is let go", () -> agent.openConnections() == 0);
    }

    @Test
    void aPlainDeviceIsAnsweredObfuscatedWithItsKey() throws Exception {
        start(Map.of());
        try (TacacsTestClient device = plain()) {
            device.send(device.acctRequest(0x2002, 0, "task_id=7", "service=shell"));
            byte[] answer = device.receive(); // revealed with the key: it parses
            TacacsPacket p = reply(answer, Tacacs.TYPE_ACCOUNTING, 0x2002, 0);
            AcctReply r = new AcctReply();
            assertThat(r.wrap(new UnsafeBuffer(answer), p.bodyOffset(), p.bodyLength()))
                    .isEqualTo(TacacsStatus.OK);
            assertThat(r.status()).isEqualTo(Tacacs.ACCT_STATUS_ERROR);
        }
        assertThat(agent.get(false, Counter.ACCOUNTING)).isEqualTo(1);
        assertThat(agent.get(false, Counter.REPLIES)).isEqualTo(1);
    }

    @Test
    void singleConnectionModeCarriesSessionAfterSession() throws Exception {
        start(Map.of());
        int flags = Tacacs.FLAG_SINGLE_CONNECT;
        try (TacacsTestClient device = plain()) {
            device.send(device.authorRequest(1, flags, "service=shell", "cmd=show", "cmd-arg=version"));
            byte[] first = device.receive();
            TacacsPacket p = reply(first, Tacacs.TYPE_AUTHORIZATION, 1, flags);
            AuthorResponse r = new AuthorResponse();
            assertThat(r.wrap(new UnsafeBuffer(first), p.bodyOffset(), p.bodyLength()))
                    .isEqualTo(TacacsStatus.OK);
            assertThat(r.status()).isEqualTo(Tacacs.AUTHOR_STATUS_ERROR);
            device.send(device.authenStart(2, flags, "bob"));
            reply(device.receive(), Tacacs.TYPE_AUTHENTICATION, 2, flags);
            device.send(device.acctRequest(3, flags, "task_id=1"));
            reply(device.receive(), Tacacs.TYPE_ACCOUNTING, 3, flags);
            assertThat(device.closedByServer()).as("the connection stays").isFalse();
        }
        assertThat(agent.get(false, Counter.SINGLE_CONNECT)).isEqualTo(1);
        assertThat(agent.get(false, Counter.REPLIES)).isEqualTo(3);
    }

    @Test
    void withoutSingleConnectionModeAllowedTheFlagIsNotEchoed() throws Exception {
        start(Map.of("tacacs.single.connect", "false"));
        try (TacacsTestClient device = tls("nas-1")) {
            device.send(device.authorRequest(5, Tacacs.FLAG_SINGLE_CONNECT, "service=shell"));
            reply(device.receive(), Tacacs.TYPE_AUTHORIZATION, 5, Tacacs.FLAG_UNENCRYPTED);
            assertThat(device.closedByServer()).isTrue();
        }
        assertThat(agent.get(true, Counter.SINGLE_CONNECT)).isZero();
    }

    @Test
    void packetsArriveInPiecesAndLongOnesGrowTheInput() throws Exception {
        start(Map.of());
        String[] args = new String[200];
        for (int i = 0; i < args.length; i++) {
            args[i] = "cmd-arg=" + "x".repeat(60) + i; // about 14 KB of arguments: past the initial room
        }
        try (TacacsTestClient device = plain()) {
            byte[] packet = device.hidden(device.authorRequest(9, Tacacs.FLAG_SINGLE_CONNECT, args));
            assertThat(packet.length).isGreaterThan(10_000);
            for (int at = 0; at < packet.length; at += 997) {
                device.sendRaw(java.util.Arrays.copyOfRange(packet, at, Math.min(packet.length, at + 997)));
                Thread.sleep(1);
            }
            reply(device.receive(), Tacacs.TYPE_AUTHORIZATION, 9, Tacacs.FLAG_SINGLE_CONNECT);
            byte[] small = device.hidden(device.acctRequest(10, Tacacs.FLAG_SINGLE_CONNECT, "task_id=2"));
            for (byte b : small) { // one byte at a time
                device.sendRaw(new byte[] {b});
            }
            reply(device.receive(), Tacacs.TYPE_ACCOUNTING, 10, Tacacs.FLAG_SINGLE_CONNECT);
        }
    }

    @Test
    void aPacketOutOfSequenceIsAnsweredWithAnError() throws Exception {
        start(Map.of());
        try (TacacsTestClient device = tls("nas-1")) {
            byte[] packet = device.authenStart(11, 0, "alice");
            packet[2] = 3; // a CONTINUE's number, of a session never started
            device.send(packet);
            byte[] answer = device.receive();
            TacacsPacket p = new TacacsPacket();
            assertThat(p.wrapReply(new UnsafeBuffer(answer), 0, answer.length, 1 << 16))
                    .isEqualTo(TacacsStatus.OK);
            assertThat(p.sequenceNumber()).isEqualTo(4);
            assertThat(authenStatus(answer, p)).isEqualTo(Tacacs.AUTHEN_STATUS_ERROR);
        }
        assertThat(agent.get(true, Counter.BAD_SEQUENCE)).isEqualTo(1);
    }

    @Test
    void aStartWithTheWrongMinorVersionIsCounted() throws Exception {
        start(Map.of());
        try (TacacsTestClient device = tls("nas-1")) {
            byte[] packet = device.authenStart(12, 0, "alice");
            packet[0] = (byte) 0xC0; // PAP needs minor version 1
            device.send(packet);
            assertThat(device.receive()).isNotNull();
        }
        assertThat(agent.get(true, Counter.BAD_VERSION)).isEqualTo(1);
    }

    /** Each malformed packet closes its connection, counted by what was wrong. */
    @Test
    void malformedPacketsCloseTheConnection() throws Exception {
        start(Map.of("tacacs.max.body", "2048"));
        try (TacacsTestClient device = tls("nas-1")) {
            byte[] obfuscated = device.authenStart(20, 0, "alice");
            obfuscated[3] = 0; // not flagged UNENCRYPTED over TLS
            device.sendRaw(obfuscated);
            assertThat(device.closedByServer()).isTrue();
        }
        try (TacacsTestClient device = plain()) {
            device.sendRaw(device.authenStart(21, Tacacs.FLAG_UNENCRYPTED, "alice")); // in clear over plain TCP
            assertThat(device.closedByServer()).isTrue();
        }
        try (TacacsTestClient device = TacacsTestClient.plain(radiusServer.tacacsPort(false), "a-wrong-key")) {
            device.send(device.authorRequest(22, 0, "service=shell", "cmd=show"));
            assertThat(device.closedByServer())
                    .as("revealed with the right key, garbage")
                    .isTrue();
        }
        try (TacacsTestClient device = plain()) {
            byte[] packet = device.acctRequest(23, 0, "task_id=1");
            packet[0] = (byte) 0xB0; // major version 0xB
            device.send(packet);
            assertThat(device.closedByServer()).isTrue();
        }
        try (TacacsTestClient device = plain()) {
            byte[] packet = device.acctRequest(24, 0, "task_id=1");
            packet[2] = 2; // even: a server's number
            device.send(packet);
            assertThat(device.closedByServer()).isTrue();
        }
        try (TacacsTestClient device = plain()) {
            byte[] header = device.acctRequest(25, 0, "task_id=1");
            new UnsafeBuffer(header).putInt(8, 4096, ByteOrder.BIG_ENDIAN); // past tacacs.max.body
            device.sendRaw(java.util.Arrays.copyOf(header, Tacacs.HEADER_LENGTH));
            assertThat(device.closedByServer()).isTrue();
        }
        assertThat(agent.get(true, Counter.OBFUSCATION_MISMATCH)).isEqualTo(1);
        assertThat(agent.get(false, Counter.OBFUSCATION_MISMATCH)).isEqualTo(1);
        assertThat(agent.get(false, Counter.MALFORMED))
                .as("wrong key, version, sequence")
                .isEqualTo(3);
        assertThat(agent.get(false, Counter.TOO_LONG)).isEqualTo(1);
        Await.until(Duration.ofSeconds(5), "every connection let go", () -> agent.openConnections() == 0);
    }

    @Test
    void devicesNotAllowedAreRefused() throws Exception {
        start(Map.of("nas.local.tacacs.identity", "router-1.example"));
        assertThat(refused(TestPki.clientContext(null, pki.ca, "TLSv1.3")))
                .as("no client certificate")
                .isTrue();
        assertThat(refused(TestPki.clientContext(stranger.client("router-1.example"), pki.ca, "TLSv1.3")))
                .as("a certificate of another CA")
                .isTrue();
        assertThat(refused(TestPki.clientContext(pki.client("router-2.example"), pki.ca, "TLSv1.3")))
                .as("the handshake passes, the identity does not")
                .isTrue();
        try (TacacsTestClient device = tls("router-1.example")) {
            device.send(device.authenStart(31, 0, "alice"));
            assertThat(device.receive()).as("the identity it names").isNotNull();
        }
        assertThat(agent.get(true, Counter.NAS_REFUSED)).isEqualTo(1);
    }

    /** Whether a device with this TLS context is turned away: at the handshake, or with its first packet unanswered. */
    private boolean refused(javax.net.ssl.SSLContext context) {
        try (TacacsTestClient device = TacacsTestClient.tls(radiusServer.tacacsPort(true), context)) {
            device.send(device.authenStart(30, 0, "alice"));
            return device.closedByServer();
        } catch (IOException e) {
            return true; // the handshake failed
        }
    }

    @Test
    void aDeviceWithoutAKeyIsRefusedPlainTacacs() throws Exception {
        start(Map.of(
                "nas.local.tacacs.key",
                REMOVE,
                "nas.other.address",
                "10.9.9.9",
                "nas.other.secret",
                "s",
                "nas.other.tacacs.key",
                "other-key"));
        try (TacacsTestClient device = plain()) {
            assertThat(device.closedByServer()).isTrue();
        }
        assertThat(agent.get(false, Counter.NAS_REFUSED)).isEqualTo(1);
    }

    @Test
    void connectionsAreLimitedInTotalAndPerDevice() throws Exception {
        start(Map.of("tacacs.connections", "2", "tacacs.connections.per.device", "1"));
        try (TacacsTestClient first = plain();
                TacacsTestClient second = plain()) {
            assertThat(second.closedByServer()).as("one per device").isTrue();
            assertThat(first.closedByServer()).isFalse();
            assertThat(agent.get(false, Counter.DEVICE_LIMIT)).isEqualTo(1);
            assertThat(refused(TestPki.clientContext(pki.client("nas-1"), pki.ca, "TLSv1.3")))
                    .as("the device's second connection, over TLS")
                    .isTrue();
            assertThat(agent.get(true, Counter.DEVICE_LIMIT)).isEqualTo(1);
            try (Socket held = new Socket("127.0.0.1", radiusServer.tacacsPort(true));
                    Socket third = new Socket("127.0.0.1", radiusServer.tacacsPort(true))) {
                third.setSoTimeout(5_000);
                assertThat(third.getInputStream().read()).as("every slot taken").isEqualTo(-1);
                assertThat(held.isConnected()).isTrue();
            }
            assertThat(agent.get(true, Counter.CONNECTIONS_REFUSED)).isEqualTo(1);
        }
    }

    @Test
    void idleConnectionsAndStalledHandshakesTimeOut() throws Exception {
        start(Map.of("tacacs.idle.timeout", "300ms", "tacacs.handshake.timeout", "300ms"));
        try (TacacsTestClient device = plain();
                Socket silent = new Socket("127.0.0.1", radiusServer.tacacsPort(true))) {
            silent.setSoTimeout(5_000);
            assertThat(device.closedByServer()).as("idle").isTrue();
            // no handshake: at most TLS's closing alert, then the end of the stream (readAllBytes times out otherwise)
            assertThat(silent.getInputStream().readAllBytes()).hasSizeLessThan(64);
        }
        assertThat(agent.get(false, Counter.TIMED_OUT)).isEqualTo(1);
        assertThat(agent.get(true, Counter.TIMED_OUT)).isEqualTo(1);
    }

    @Test
    void readinessMetricsAndTheCertificateExpiry() throws Exception {
        start(Map.of());
        assertThat(radiusServer.tacacsPort(true)).isPositive();
        assertThat(radiusServer.tacacsPort(false)).isPositive();
        try (TacacsTestClient device = tls("nas-1")) {
            device.send(device.authorRequest(50, 0, "service=shell"));
            assertThat(device.receive()).isNotNull();
        }
        String metrics = radiusServer.metrics();
        io.radiusward.common.management.PrometheusWriter.validate(metrics);
        assertThat(metrics)
                .contains("radiusward_server_tacacs_total{server=\"1\",transport=\"tls\",result=\"authorization\"} 1")
                .contains("radiusward_server_tacacs_total{server=\"1\",transport=\"plain\",result=\"replies\"} 0")
                .contains("radiusward_server_tacacs_connections{server=\"1\"}")
                .contains("radiusward_server_tacacs_tls_reloads_total{server=\"1\",use=\"tacacs\",result=\"loaded\"}")
                .contains("radiusward_tls_certificate_expiry_timestamp_seconds{server=\"1\",use=\"tacacs\"}");
    }

    @Test
    void onlyTheListenersItsDevicesNeedAreOpened() throws Exception {
        start(Map.of("nas.local.tacacs", "false", "tacacs.tls.port", REMOVE));
        assertThat(radiusServer.tacacsPort(true))
                .as("no device over TLS, no port set")
                .isEqualTo(-1);
        assertThat(radiusServer.tacacsPort(false)).isPositive();
        assertThat(radiusServer.metrics()).doesNotContain("transport=\"tls\"");
    }

    @Test
    void aSetPortWithItsCertificateIsOpenForDevicesAddedLater() throws Exception {
        start(Map.of("nas.local.tacacs", "false"));
        assertThat(radiusServer.tacacsPort(true))
                .as("no device over TLS yet, but tacacs.tls.port is set and default's certificate configured: a"
                        + " device a reload or the configuration database adds finds it open")
                .isPositive();
    }
}

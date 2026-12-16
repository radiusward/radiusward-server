/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.TestPki;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * ADR 0074, V5b: a virtual server's RadSec and plain TCP listeners. A connection is bound to a NAS entry of the
 * virtual server whose listener it reached, by address or by certificate, and its requests are decided as that
 * virtual server's.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
class VirtualServerStreamsIT {

    private static final byte[] HOTEL = "hotel-secret".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    static Path dir;

    static TestPki pki;

    @BeforeAll
    static void certificates() throws Exception {
        pki = new TestPki(dir, "radsec");
    }

    @Test
    void eachVirtualServerAnswersItsOwnNasEntriesOnItsOwnRadsecAndTcpListeners() throws Exception {
        Path staff = Files.writeString(dir.resolve("staff"), "nemo    Cleartext-Password := \"arctangent\"\n");
        Path guests = Files.writeString(dir.resolve("guests"), "guest-1 Cleartext-Password := \"lounge-pass\"\n");
        Map<String, String> settings = new HashMap<>(Map.of(
                "auth.stores",
                "staff",
                "auth.store.staff.type",
                "file",
                "auth.store.staff.path",
                staff.toString(),
                "auth.plugins.dir",
                dir.resolve("no-plugins").toString(),
                "auth.reject.delay",
                "0s",
                "radsec.enabled",
                "true",
                "radsec.port",
                "0",
                "radsec.certificate",
                pki.serverPem.toString(),
                "radsec.key",
                pki.serverKey.toString(),
                "radsec.ca",
                pki.caPem.toString()));
        settings.putAll(Map.of(
                "radius.tcp.enabled", "true",
                "radius.tcp.auth.port", "0",
                "radius.tcp.acct.port", "0",
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII),
                "nas.local.radsec", "true",
                "nas.local.tcp", "true"));
        settings.putAll(Map.of(
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.auth.port", "0",
                "virtual-server.harbour.radsec.port", "0",
                "virtual-server.harbour.tcp.auth.port", "0",
                "virtual-server.harbour.tcp.accounting.port", "0",
                "virtual-server.harbour.auth.stores", "guests",
                "virtual-server.harbour.auth.store.guests.type", "file",
                "virtual-server.harbour.auth.store.guests.path", guests.toString()));
        settings.putAll(Map.of(
                "nas.hotel.address", "127.0.0.1",
                "nas.hotel.secret", "hotel-secret",
                "nas.hotel.tcp", "true",
                "nas.hotel.virtual-server", "harbour",
                "nas.venue.radsec", "true",
                "nas.venue.radsec.identity", "venue-1",
                "nas.venue.virtual-server", "harbour"));
        Config config = Config.of(settings);
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        ServerConfig server =
                UdpAgentTest.config(Duration.ZERO, 1024, dir.resolve("aeron").toString());
        try (RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(config, auth))
                .radsec(RadsecConfig.from(config, "127.0.0.1"))
                .virtualServers(VirtualServers.from(config, "127.0.0.1", server.listenPort(), 0))
                .virtualServerHandlers((dictionary, v) -> VirtualServerAuth.own(config, v.name())
                        ? RadiusServer.storeHandler(VirtualServerAuth.of(config, v.name()), auth)
                                .apply(dictionary)
                        : null)
                .start()) {
            int harbourTcp = radius.streamPort("harbour", "tcp-auth");
            int harbourRadsec = radius.streamPort("harbour", "radsec");
            assertThat(harbourTcp).isPositive().isNotEqualTo(radius.tcpPort(true));
            assertThat(harbourRadsec).isPositive().isNotEqualTo(radius.radsecPort());

            // plain TCP from 127.0.0.1: default's entry on default's port, harbour's on harbour's
            assertThat(tcp(radius.tcpPort(true), "nemo", "arctangent", AuthAgentTest.SECRET))
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(tcp(harbourTcp, "guest-1", "lounge-pass", HOTEL))
                    .as("hotel's secret, harbour's store")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(tcp(harbourTcp, "nemo", "arctangent", HOTEL))
                    .as("default's user is not harbour's")
                    .isEqualTo(RadiusCode.ACCESS_REJECT);
            assertThat(tcp(harbourTcp, "guest-1", "lounge-pass", AuthAgentTest.SECRET))
                    .as("default's entry is never found on harbour's port: wrong secret, no answer")
                    .isEqualTo(-1);

            // RadSec: by address on default's listener, by certificate alone on harbour's
            assertThat(radsec(radius.radsecPort(), "nas-1", "nemo", "arctangent"))
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(radsec(harbourRadsec, "venue-1", "guest-1", "lounge-pass"))
                    .as("venue's certificate: harbour's entry and store")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(radsec(harbourRadsec, "nas-1", "guest-1", "lounge-pass"))
                    .as("default's local entry allows RadSec, but not on harbour's listener")
                    .isEqualTo(-1);
            assertThat(radsec(radius.radsecPort(), "venue-1", "guest-1", "lounge-pass"))
                    .as("by address default's local entry answers, never harbour's venue")
                    .isEqualTo(RadiusCode.ACCESS_REJECT);

            assertThat(radius.stateJson())
                    .contains("\"radsec\":{\"port\":" + harbourRadsec + ",\"state\":\"listening\"}")
                    .contains("\"tcp\":{\"authPort\":" + harbourTcp);

            // entries bound to connections change with a restart only: removed or moved, the reload is refused
            Map<String, String> removed = new HashMap<>(settings);
            removed.keySet().removeIf(k -> k.startsWith("nas.venue."));
            assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> radius.reload(Config.of(removed))))
                    .hasMessageContaining("nas.venue: an entry reached over RadSec, DTLS, TCP or TACACS+");
            Map<String, String> toDefault = new HashMap<>(settings);
            toDefault.remove("nas.hotel.virtual-server");
            toDefault.put("nas.hotel.address", "127.0.0.2");
            assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> radius.reload(Config.of(toDefault))))
                    .hasMessageContaining("nas.hotel: an entry reached over");
            assertThat(radsec(harbourRadsec, "venue-1", "guest-1", "lounge-pass"))
                    .as("nothing reloaded: venue still harbour's")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);

            Map<String, String> rehosted = new HashMap<>(settings);
            rehosted.put("virtual-server.harbour.listen.host", "0.0.0.0");
            assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> radius.reload(Config.of(rehosted))))
                    .as("its listeners stay on the address they bound: a change is refused, not half done")
                    .hasMessageContaining("change with a restart");

            Map<String, String> moved = new HashMap<>(settings);
            moved.put("virtual-server.harbour.tcp.auth.port", Integer.toString(io.radiusward.testing.Ports.freePort()));
            assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> radius.reload(Config.of(moved))))
                    .hasMessageContaining("DTLS and TACACS+ ports change with a restart");
            assertThat(tcp(harbourTcp, "guest-1", "lounge-pass", HOTEL))
                    .as("nothing reloaded")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
        }
    }

    /** V2c over plain TCP: the previous secret is accepted there too until its end (its secret is the UDP one). */
    @Test
    void thePreviousSecretWorksOverPlainTcpDuringItsOverlap() throws Exception {
        Path staff = Files.writeString(dir.resolve("staff-tcp"), "nemo    Cleartext-Password := \"arctangent\"\n");
        Map<String, String> settings = new HashMap<>(Map.of(
                "auth.stores", "staff",
                "auth.store.staff.type", "file",
                "auth.store.staff.path", staff.toString(),
                "auth.plugins.dir", dir.resolve("no-plugins").toString(),
                "auth.reject.delay", "0s",
                "radius.tcp.enabled", "true",
                "radius.tcp.auth.port", "0",
                "radius.tcp.acct.port", "0"));
        settings.putAll(Map.of(
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", "the-new-secret",
                "nas.local.secret.previous", new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII),
                "nas.local.secret.previous.until",
                        java.time.Instant.now().plusSeconds(3600).toString(),
                "nas.local.tcp", "true"));
        Config config = Config.of(settings);
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        ServerConfig server = UdpAgentTest.config(
                Duration.ZERO, 1024, dir.resolve("aeron-tcp").toString());
        try (RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(config, auth))
                .radsec(RadsecConfig.from(config, "127.0.0.1"))
                .start()) {
            int port = radius.tcpPort(true);
            assertThat(tcp(port, "nemo", "arctangent", "the-new-secret".getBytes(StandardCharsets.US_ASCII)))
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(tcp(port, "nemo", "arctangent", AuthAgentTest.SECRET))
                    .as("the previous secret, before its end")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
        }
    }

    /** A stream port already taken: reported failed at once, never waited on, and closed cleanly. */
    @Test
    void aStreamPortThatCannotBeBoundIsReportedFailedAtOnce() throws Exception {
        try (java.net.ServerSocket squatter =
                new java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) {
            Map<String, String> settings = new HashMap<>(Map.of(
                    "radsec.enabled", "true",
                    "radsec.port", "0",
                    "radsec.certificate", pki.serverPem.toString(),
                    "radsec.key", pki.serverKey.toString(),
                    "radsec.ca", pki.caPem.toString(),
                    "nas.local.address", "127.0.0.1",
                    "nas.local.secret", "s",
                    "nas.local.radsec", "true",
                    "virtual-server.harbour.accounting.port", "0"));
            settings.put("virtual-server.harbour.radsec.port", Integer.toString(squatter.getLocalPort()));
            Config config = Config.of(settings);
            ServerConfig server = UdpAgentTest.config(
                    Duration.ZERO, 1024, dir.resolve("aeron-busy").toString());
            RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                    .radsec(RadsecConfig.from(config, "127.0.0.1"))
                    .virtualServers(VirtualServers.from(config, "127.0.0.1", server.listenPort(), -1))
                    .start();
            long started = System.nanoTime();
            assertThat(radius.streamPort("harbour", "radsec")).isEqualTo(-1);
            assertThat(radius.stateJson()).contains("\"radsec\":{\"port\":-1,\"state\":\"failed\"}");
            assertThat(Duration.ofNanos(System.nanoTime() - started))
                    .as("no 5 s wait per call for a listener that will never bind")
                    .isLessThan(Duration.ofSeconds(3));
            radius.close(); // a start that failed midway closes without an error
        }
    }

    /** V5c: a virtual server's DTLS socket, with associations bound to its entries only. */
    @Test
    void eachVirtualServerAnswersItsOwnNasEntriesOnItsOwnDtlsSocket() throws Exception {
        Path staff = Files.writeString(dir.resolve("staff"), "nemo    Cleartext-Password := \"arctangent\"\n");
        Path guests = Files.writeString(dir.resolve("guests"), "guest-1 Cleartext-Password := \"lounge-pass\"\n");
        Map<String, String> settings = new HashMap<>(Map.of(
                "auth.stores",
                "staff",
                "auth.store.staff.type",
                "file",
                "auth.store.staff.path",
                staff.toString(),
                "auth.plugins.dir",
                dir.resolve("no-plugins").toString(),
                "auth.reject.delay",
                "0s",
                "radsec.dtls.enabled",
                "true",
                "radsec.dtls.port",
                "0",
                "radsec.certificate",
                pki.serverPem.toString(),
                "radsec.key",
                pki.serverKey.toString(),
                "radsec.ca",
                pki.caPem.toString()));
        settings.putAll(Map.of(
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII),
                "nas.local.dtls", "true",
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.auth.port", "0",
                "virtual-server.harbour.dtls.port", "0",
                "virtual-server.harbour.auth.stores", "guests",
                "virtual-server.harbour.auth.store.guests.type", "file",
                "virtual-server.harbour.auth.store.guests.path", guests.toString()));
        settings.putAll(Map.of(
                "nas.venue.dtls", "true",
                "nas.venue.dtls.identity", "venue-1",
                "nas.venue.virtual-server", "harbour"));
        Config config = Config.of(settings);
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        ServerConfig server = UdpAgentTest.config(
                Duration.ZERO, 1024, dir.resolve("aeron-dtls").toString());
        try (RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(config, auth))
                .radsec(RadsecConfig.from(config, "127.0.0.1"))
                .virtualServers(VirtualServers.from(config, "127.0.0.1", server.listenPort(), 0))
                .virtualServerHandlers((dictionary, v) -> VirtualServerAuth.own(config, v.name())
                        ? RadiusServer.storeHandler(VirtualServerAuth.of(config, v.name()), auth)
                                .apply(dictionary)
                        : null)
                .start()) {
            int harbour = radius.streamPort("harbour", "dtls");
            assertThat(harbour).isPositive().isNotEqualTo(radius.dtlsPort());

            assertThat(dtls(radius.dtlsPort(), "nas-1", "nemo", "arctangent")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(dtls(harbour, "venue-1", "guest-1", "lounge-pass"))
                    .as("venue's certificate on harbour's socket: harbour's entry and store")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(dtls(harbour, "venue-1", "nemo", "arctangent"))
                    .as("default's user is not harbour's")
                    .isEqualTo(RadiusCode.ACCESS_REJECT);
            assertThat(dtls(harbour, "nas-1", "guest-1", "lounge-pass"))
                    .as("default's local entry allows DTLS, but not on harbour's socket")
                    .isEqualTo(-1);
            assertThat(radius.stateJson()).contains("\"dtls\":{\"port\":" + harbour + ",\"state\":\"listening\"}");

            Map<String, String> moved = new HashMap<>(settings);
            moved.put("virtual-server.harbour.dtls.port", Integer.toString(io.radiusward.testing.Ports.freePort()));
            assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> radius.reload(Config.of(moved))))
                    .hasMessageContaining("DTLS and TACACS+ ports change with a restart");
        }
    }

    /** V5d: a virtual server's TACACS+ listeners, plain and TLS, bound to its devices only. */
    @Test
    void eachVirtualServerAnswersItsOwnDevicesOnItsOwnTacacsListeners() throws Exception {
        Map<String, String> settings = new HashMap<>(Map.of(
                "tacacs.enabled", "true",
                "tacacs.tls.port", "0",
                "tacacs.plain.port", "0",
                "tacacs.tls.certificate", pki.serverPem.toString(),
                "tacacs.tls.key", pki.serverKey.toString(),
                "tacacs.tls.ca", pki.caPem.toString(),
                "tacacs.auth.timeout", "500ms"));
        settings.putAll(Map.of(
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", "radius-secret",
                "nas.local.tacacs", "true",
                "nas.local.tacacs.key", "default-key",
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.tacacs.tls.port", "0",
                "virtual-server.harbour.tacacs.plain.port", "0"));
        settings.putAll(Map.of(
                "nas.hotel.address", "127.0.0.1",
                "nas.hotel.secret", "hotel-secret",
                "nas.hotel.tacacs.key", "harbour-key",
                "nas.hotel.virtual-server", "harbour",
                "nas.venue.tacacs", "true",
                "nas.venue.tacacs.identity", "venue-1",
                "nas.venue.virtual-server", "harbour"));
        Config config = Config.of(settings);
        ServerConfig server = UdpAgentTest.config(
                Duration.ZERO, 1024, dir.resolve("aeron-tacacs").toString());
        try (RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                .tacacs(TacacsConfig.from(config, "127.0.0.1"))
                .virtualServers(VirtualServers.from(config, "127.0.0.1", server.listenPort(), -1))
                .start()) {
            TacacsAgent agent = radius.tacacsAgent();
            int harbourPlain = radius.streamPort("harbour", "tacacs-plain");
            int harbourTls = radius.streamPort("harbour", "tacacs-tls");
            assertThat(harbourPlain).isPositive().isNotEqualTo(radius.tacacsPort(false));
            assertThat(harbourTls).isPositive().isNotEqualTo(radius.tacacsPort(true));

            // plain: the same address is local on default's port and hotel on harbour's, each with its own key
            assertThat(accounted(TacacsTestClient.plain(radius.tacacsPort(false), "default-key")))
                    .isTrue();
            assertThat(accounted(TacacsTestClient.plain(harbourPlain, "harbour-key")))
                    .as("hotel's key on harbour's port")
                    .isTrue();
            assertThat(accounted(TacacsTestClient.plain(harbourPlain, "default-key")))
                    .as("local's key is not hotel's: the answer does not reveal")
                    .isFalse();

            // TLS: venue by its certificate on harbour's listener; default's certificate refused there
            assertThat(accounted(TacacsTestClient.tls(
                            harbourTls, TestPki.clientContext(pki.client("venue-1"), pki.ca, "TLSv1.3"))))
                    .isTrue();
            assertThat(agent.get(true, TacacsAgent.Counter.NAS_REFUSED)).isZero();
            assertThat(accounted(TacacsTestClient.tls(
                            harbourTls, TestPki.clientContext(pki.client("nas-1"), pki.ca, "TLSv1.3"))))
                    .as("local allows TLS, but not on harbour's listener")
                    .isFalse();
            assertThat(agent.get(true, TacacsAgent.Counter.NAS_REFUSED)).isEqualTo(1);

            assertThat(radius.stateJson())
                    .contains("\"tacacs\":{\"tlsPort\":" + harbourTls + ",\"plainPort\":" + harbourPlain);
            Map<String, String> moved = new HashMap<>(settings);
            moved.put(
                    "virtual-server.harbour.tacacs.plain.port",
                    Integer.toString(io.radiusward.testing.Ports.freePort()));
            assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> radius.reload(Config.of(moved))))
                    .hasMessageContaining("DTLS and TACACS+ ports change with a restart");
        }
    }

    /** Whether one accounting request is answered with a reply that reads (ERROR here: no cluster). */
    private static boolean accounted(TacacsTestClient device) throws IOException {
        try (device) {
            device.send(device.acctRequest(0x2002, 0, "task_id=7", "service=shell"));
            byte[] answer = device.receive();
            if (answer == null) {
                return false;
            }
            io.radiusward.tacacs.codec.TacacsPacket p = new io.radiusward.tacacs.codec.TacacsPacket();
            if (p.wrapReply(new org.agrona.concurrent.UnsafeBuffer(answer), 0, answer.length, 1 << 16)
                    != io.radiusward.tacacs.codec.TacacsStatus.OK) {
                return false;
            }
            io.radiusward.tacacs.codec.AcctReply r = new io.radiusward.tacacs.codec.AcctReply();
            return r.wrap(new org.agrona.concurrent.UnsafeBuffer(answer), p.bodyOffset(), p.bodyLength())
                            == io.radiusward.tacacs.codec.TacacsStatus.OK
                    && r.status() == io.radiusward.tacacs.codec.Tacacs.ACCT_STATUS_ERROR;
        } catch (IOException e) {
            return false; // refused: closed after the handshake
        }
    }

    /**
     * DTLS strangers (no NAS entry for the address) may start a handshake only on a socket whose virtual server finds
     * entries by certificate alone: here harbour's, never default's, which has none.
     */
    @Test
    void aStrangersClientHelloIsRefusedOnASocketWithoutCertificateOnlyEntries() throws Exception {
        Map<String, String> settings = new HashMap<>(Map.of(
                "radsec.dtls.enabled", "true",
                "radsec.dtls.port", "0",
                "radsec.certificate", pki.serverPem.toString(),
                "radsec.key", pki.serverKey.toString(),
                "radsec.ca", pki.caPem.toString(),
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", "s",
                "nas.local.dtls", "true"));
        settings.putAll(Map.of(
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.dtls.port", "0",
                "virtual-server.harbour.listen.host", "::",
                "nas.venue.dtls", "true",
                "nas.venue.dtls.identity", "venue-1",
                "nas.venue.virtual-server", "harbour"));
        Config config = Config.of(settings);
        ServerConfig server = UdpAgentTest.config(
                Duration.ZERO, 1024, dir.resolve("aeron-stranger").toString());
        try (RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                        .radsec(RadsecConfig.from(config, "::")) // default's DTLS socket on both stacks
                        .virtualServers(VirtualServers.from(config, "::", server.listenPort(), -1))
                        .start();
                java.net.DatagramSocket stranger = new java.net.DatagramSocket(
                        new java.net.InetSocketAddress(java.net.InetAddress.getByName("::1"), 0))) {
            RadsecAgent agent = radius.radsecAgent();
            // a DTLS 1.2 record carrying a ClientHello in epoch 0 (all the server looks at before associating)
            byte[] hello = {22, (byte) 0xFE, (byte) 0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1};
            java.net.InetAddress v6 = java.net.InetAddress.getByName("::1");
            stranger.send(new java.net.DatagramPacket(hello, hello.length, v6, radius.dtlsPort()));
            io.radiusward.testing.Await.until(
                    Duration.ofSeconds(5),
                    "refused on default's socket",
                    () -> agent.getDtls(RadsecAgent.Counter.NAS_REFUSED) == 1);
            assertThat(agent.getDtls(RadsecAgent.Counter.CONNECTIONS_ACCEPTED))
                    .as("no state kept for a stranger where nothing is found by certificate")
                    .isZero();
            stranger.send(new java.net.DatagramPacket(hello, hello.length, v6, radius.streamPort("harbour", "dtls")));
            io.radiusward.testing.Await.until(
                    Duration.ofSeconds(5),
                    "a handshake begun on harbour's",
                    () -> agent.getDtls(RadsecAgent.Counter.CONNECTIONS_ACCEPTED) == 1);
            assertThat(agent.getDtls(RadsecAgent.Counter.NAS_REFUSED)).isEqualTo(1);
        }
    }

    /** The answer's code to one Access-Request over DTLS with a client certificate for {@code cn}; -1 for none. */
    private static int dtls(int port, String cn, String user, String password) throws Exception {
        try (DtlsClient client = new DtlsClient(port, TestPki.clientContext(pki.client(cn), pki.ca, "DTLS"))) {
            client.send(AuthAgentTest.accessRequest(1, user, password, DtlsIT.DTLS));
            byte[] answer = client.receive(1_500);
            return answer == null ? -1 : answer[0] & 0xFF;
        }
    }

    /** The answer's code to one Access-Request over plain TCP; -1 for none. */
    private static int tcp(int port, String user, String password, byte[] secret) throws IOException {
        try (RadiusTcpIT.TcpClient client = new RadiusTcpIT.TcpClient(port)) {
            client.send(AuthAgentTest.accessRequest(1, user, password, secret));
            byte[] answer = client.receive();
            return answer == null ? -1 : answer[0] & 0xFF;
        }
    }

    /** The answer's code to one Access-Request over RadSec with a client certificate for {@code cn}; -1 for none. */
    private static int radsec(int port, String cn, String user, String password) throws Exception {
        try (RadsecClient client = new RadsecClient(port, TestPki.clientContext(pki.client(cn), pki.ca), "TLSv1.3")) {
            client.send(AuthAgentTest.accessRequest(1, user, password, RadsecIT.RADSEC));
            byte[] answer = client.receive();
            return answer == null ? -1 : answer[0] & 0xFF;
        } catch (IOException e) {
            return -1; // refused: the connection closed after the handshake
        }
    }
}

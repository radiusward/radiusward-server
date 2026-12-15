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

            Map<String, String> moved = new HashMap<>(settings);
            moved.put("virtual-server.harbour.tcp.auth.port", Integer.toString(io.radiusward.testing.Ports.freePort()));
            assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> radius.reload(Config.of(moved))))
                    .hasMessageContaining("RadSec, TCP and DTLS ports change with a restart");
            assertThat(tcp(harbourTcp, "guest-1", "lounge-pass", HOTEL))
                    .as("nothing reloaded")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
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
                    .hasMessageContaining("RadSec, TCP and DTLS ports change with a restart");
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

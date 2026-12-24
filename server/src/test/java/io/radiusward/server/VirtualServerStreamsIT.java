/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.radiusward.client.RadiusClient;
import io.radiusward.client.Response;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.Await;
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
        settings.putAll(Map.of( // its own EAP-TLS, with the test CA: reported for a console to name
                "virtual-server.harbour.auth.eap.methods", "tls",
                "virtual-server.harbour.auth.eap.tls.certificate", pki.serverPem.toString(),
                "virtual-server.harbour.auth.eap.tls.key", pki.serverKey.toString(),
                "virtual-server.harbour.auth.eap.tls.ca", pki.caPem.toString()));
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
            assertThat(api(radius, "/harbour"))
                    .as("whom a device's certificate must be signed by, for a console to name")
                    .contains("\"socket\":\"radsec\",\"transport\":\"tls\",\"port\":" + harbourRadsec)
                    .contains("\"trustedCas\":[\"CN=radsec Test CA\"]");
            assertThat(api(radius, "/harbour"))
                    .as("its own EAP: the certificate it presents and whom a client's must be signed by")
                    .containsPattern("\"eap\":\\{\"methods\":\\[\"tls\"\\],\"certificate\":\"CN=[^\"]+\","
                            + "\"trustedCas\":\\[\"CN=radsec Test CA\"\\],\"peapInner\":\\[],\"ttlsInner\":\\[],"
                            + "\"tlsVersions\":\\[\"TLSv1.2\",\"TLSv1.3\"\\]}");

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

            // S4: a reload adds, removes and moves entries reached over RadSec and TCP
            RadsecAgent agent = radius.radsecAgent();
            Map<String, String> added = new HashMap<>(settings);
            added.put("nas.dock.radsec", "true");
            added.put("nas.dock.radsec.identity", "dock-1");
            added.put("nas.dock.virtual-server", "harbour");
            assertThat(radsec(harbourRadsec, "dock-1", "guest-1", "lounge-pass"))
                    .as("not an entry yet")
                    .isEqualTo(-1);
            radius.reload(Config.of(added));
            assertThat(radsec(harbourRadsec, "dock-1", "guest-1", "lounge-pass"))
                    .as("a new entry over RadSec, found by its certificate")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);

            try (RadiusClient venue = RadiusClient.radsec(
                                    new java.net.InetSocketAddress("127.0.0.1", harbourRadsec),
                                    TestPki.clientContext(pki.client("venue-1"), pki.ca, "TLSv1.3"))
                            .timeout(Duration.ofMillis(1_500))
                            .retries(0);
                    java.net.Socket hotel = new java.net.Socket("127.0.0.1", harbourTcp)) {
                assertThat(venue.pap("guest-1", "lounge-pass").map(Response::code))
                        .contains(RadiusCode.ACCESS_ACCEPT);
                long closedBefore = agent.get(RadsecAgent.Counter.CLOSED_BY_RELOAD)
                        + agent.getTcp(RadsecAgent.Counter.CLOSED_BY_RELOAD);
                Await.until(
                        Duration.ofSeconds(10),
                        "venue's and hotel's connections bound",
                        () -> radius.pool(radius.virtualServers().named("harbour"), ConnectionPool.STREAMS)
                                        .open()
                                >= 2);

                // venue removed, hotel moved to default: their open connections close, they rebind or are gone
                Map<String, String> changed = new HashMap<>(added);
                changed.keySet().removeIf(k -> k.startsWith("nas.venue."));
                changed.remove("nas.hotel.virtual-server");
                changed.put("nas.hotel.address", "127.0.0.2");
                radius.reload(Config.of(changed));
                hotel.setSoTimeout(10_000);
                assertThat(hotel.getInputStream().read())
                        .as("hotel's TCP connection on harbour's port closed: it is default's now")
                        .isEqualTo(-1);
                Await.until(
                        Duration.ofSeconds(10),
                        "venue's and hotel's connections closed by the reload",
                        () -> agent.get(RadsecAgent.Counter.CLOSED_BY_RELOAD)
                                        + agent.getTcp(RadsecAgent.Counter.CLOSED_BY_RELOAD)
                                == closedBefore + 2);
                assertThat(venue.pap("guest-1", "lounge-pass").map(Response::code))
                        .as("venue's connection is gone, and a new one finds no entry")
                        .isEmpty();
            }
            assertThat(radsec(harbourRadsec, "venue-1", "guest-1", "lounge-pass"))
                    .isEqualTo(-1);
            assertThat(radsec(harbourRadsec, "dock-1", "guest-1", "lounge-pass"))
                    .as("dock untouched")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);

            // back as at start: venue gets a new index (a removed one's is never given again) and works
            radius.reload(Config.of(settings));
            assertThat(radsec(harbourRadsec, "venue-1", "guest-1", "lounge-pass"))
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(tcp(harbourTcp, "guest-1", "lounge-pass", HOTEL)).isEqualTo(RadiusCode.ACCESS_ACCEPT);

            // V5: a reload moves harbour's TCP port; the old one accepts until it is closed, then closes its
            // connections
            long acceptedBefore = agent.getTcp(RadsecAgent.Counter.CONNECTIONS_ACCEPTED);
            try (java.net.Socket held = new java.net.Socket("127.0.0.1", harbourTcp)) {
                Await.until(
                        Duration.ofSeconds(10),
                        "hotel's connection on harbour's old port accepted",
                        () -> agent.getTcp(RadsecAgent.Counter.CONNECTIONS_ACCEPTED) == acceptedBefore + 1);
                int newTcp = io.radiusward.testing.Ports.freePort();
                Map<String, String> moved = new HashMap<>(settings);
                moved.put("virtual-server.harbour.tcp.auth.port", Integer.toString(newTcp));
                radius.reload(Config.of(moved));
                Await.until(
                        Duration.ofSeconds(10),
                        "harbour's TCP listener moved",
                        () -> radius.streamPort("harbour", "tcp-auth") == newTcp);
                assertThat(tcp(newTcp, "guest-1", "lounge-pass", HOTEL))
                        .as("the new port: harbour's entry and store")
                        .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                assertThat(tcp(harbourTcp, "guest-1", "lounge-pass", HOTEL))
                        .as("the old port still serves devices not moved yet")
                        .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                assertThat(radius.stateJson()).contains("\"draining\":\"" + harbourTcp + "\"");
                assertThat(api(radius, "/harbour"))
                        .contains("{\"socket\":\"auth\",\"transport\":\"tcp\",\"port\":" + harbourTcp
                                + ",\"state\":\"draining\",\"connections\":1}"); // hotel's, held open

                assertThat(radius.closePort("harbour", harbourTcp)).isTrue();
                held.setSoTimeout(10_000);
                assertThat(held.getInputStream().read())
                        .as("closing the old port closes the connections it accepted")
                        .isEqualTo(-1);
                assertThat(org.assertj.core.api.Assertions.catchThrowable(
                                () -> tcp(harbourTcp, "guest-1", "lounge-pass", HOTEL)))
                        .as("the old port is gone: connecting is refused")
                        .hasRootCauseInstanceOf(java.net.ConnectException.class);
                assertThat(tcp(newTcp, "guest-1", "lounge-pass", HOTEL)).isEqualTo(RadiusCode.ACCESS_ACCEPT);
                assertThat(radius.stateJson()).doesNotContain("\"draining\":\"" + harbourTcp + "\"");
            }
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

            // V5: moved by a reload; the old socket answers until it is closed
            int newDtls = io.radiusward.testing.Ports.freePort();
            Map<String, String> moved = new HashMap<>(settings);
            moved.put("virtual-server.harbour.dtls.port", Integer.toString(newDtls));
            radius.reload(Config.of(moved));
            Await.until(
                    Duration.ofSeconds(10),
                    "harbour's DTLS socket moved",
                    () -> radius.streamPort("harbour", "dtls") == newDtls);
            assertThat(dtls(newDtls, "venue-1", "guest-1", "lounge-pass")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(dtls(harbour, "venue-1", "guest-1", "lounge-pass"))
                    .as("still draining")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(radius.closePort("harbour", harbour)).isTrue();
            Await.until(
                    Duration.ofSeconds(10),
                    "the old DTLS socket closed",
                    () -> radius.streamPorts().stream().noneMatch(p -> p.port() == harbour));
            assertThat(dtls(harbour, "venue-1", "guest-1", "lounge-pass")).isEqualTo(-1);
            assertThat(dtls(newDtls, "venue-1", "guest-1", "lounge-pass")).isEqualTo(RadiusCode.ACCESS_ACCEPT);

            // S4: venue's DTLS entry removed by a reload: its open association closes, a new one finds no entry
            try (DtlsClient venue =
                    new DtlsClient(newDtls, TestPki.clientContext(pki.client("venue-1"), pki.ca, "DTLS"))) {
                venue.send(AuthAgentTest.accessRequest(7, "guest-1", "lounge-pass", DtlsIT.DTLS));
                assertThat(venue.receive(5_000)).as("its association made").isNotNull();
                long closed = radius.radsecAgent().getDtls(RadsecAgent.Counter.CLOSED_BY_RELOAD);
                Map<String, String> removed = new HashMap<>(moved);
                removed.keySet().removeIf(k -> k.startsWith("nas.venue."));
                radius.reload(Config.of(removed));
                Await.until(
                        Duration.ofSeconds(10),
                        "venue's association closed by the reload",
                        () -> radius.radsecAgent().getDtls(RadsecAgent.Counter.CLOSED_BY_RELOAD) == closed + 1);
            }
            assertThat(dtls(newDtls, "venue-1", "guest-1", "lounge-pass")).isEqualTo(-1);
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
            assertThat(api(radius, "/default"))
                    .as("default's listeners of tacacs.*: listed with its ports, though no peer ports of its own")
                    .contains("{\"socket\":\"tacacs\",\"transport\":\"tls\",\"port\":" + radius.tacacsPort(true)
                            + ",\"state\":\"listening\"")
                    .contains("{\"socket\":\"tacacs\",\"transport\":\"tcp\",\"port\":" + radius.tacacsPort(false)
                            + ",\"state\":\"listening\"");
            assertThat(api(radius, "/harbour"))
                    .as("harbour's own, never default's")
                    .doesNotContain("\"port\":" + radius.tacacsPort(true) + ",")
                    .doesNotContain("\"port\":" + radius.tacacsPort(false) + ",");
            // S4b: a reload changes hotel's key and adds dock: hotel's open connection closes and comes back with the
            // new key, dock connects by its certificate
            assertThat(accounted(TacacsTestClient.tls(
                            harbourTls, TestPki.clientContext(pki.client("dock-1"), pki.ca, "TLSv1.3"))))
                    .as("not a device yet")
                    .isFalse();
            try (TacacsTestClient held = TacacsTestClient.plain(harbourPlain, "harbour-key")) {
                assertThat(answers(held)).isTrue();
                long closed = agent.get(false, TacacsAgent.Counter.CLOSED_BY_RELOAD);
                Map<String, String> changed = new HashMap<>(settings);
                changed.put("nas.hotel.tacacs.key", "harbour-key-2");
                changed.put("nas.dock.tacacs", "true");
                changed.put("nas.dock.tacacs.identity", "dock-1");
                changed.put("nas.dock.virtual-server", "harbour");
                radius.reload(Config.of(changed));
                Await.until(
                        Duration.ofSeconds(10),
                        "hotel's connection with the old key closed by the reload",
                        () -> agent.get(false, TacacsAgent.Counter.CLOSED_BY_RELOAD) == closed + 1);
                assertThat(answers(held)).as("closed").isFalse();
            }
            assertThat(accounted(TacacsTestClient.plain(harbourPlain, "harbour-key-2")))
                    .as("hotel with its new key")
                    .isTrue();
            assertThat(accounted(TacacsTestClient.plain(harbourPlain, "harbour-key")))
                    .as("not with the old one")
                    .isFalse();
            assertThat(accounted(TacacsTestClient.tls(
                            harbourTls, TestPki.clientContext(pki.client("dock-1"), pki.ca, "TLSv1.3"))))
                    .as("dock, added by the reload, found by its certificate")
                    .isTrue();
            radius.reload(Config.of(settings)); // as at start for the rest

            // V5: moved by a reload; the old listener accepts until closed, then closes what it accepted
            try (TacacsTestClient held = TacacsTestClient.plain(harbourPlain, "harbour-key")) {
                assertThat(answers(held)).isTrue();
                int newPlain = io.radiusward.testing.Ports.freePort();
                Map<String, String> moved = new HashMap<>(settings);
                moved.put("virtual-server.harbour.tacacs.plain.port", Integer.toString(newPlain));
                radius.reload(Config.of(moved));
                Await.until(
                        Duration.ofSeconds(10),
                        "harbour's plain TACACS+ listener moved",
                        () -> radius.streamPort("harbour", "tacacs-plain") == newPlain);
                try (TacacsTestClient moving = TacacsTestClient.plain(newPlain, "harbour-key")) {
                    assertThat(accounted(moving)).isTrue();
                }
                assertThat(answers(held))
                        .as("a connection on the draining port goes on")
                        .isTrue();
                assertThat(radius.closePort("harbour", harbourPlain)).isTrue();
                Await.until(
                        Duration.ofSeconds(10),
                        "the old listener and its connection closed",
                        () -> radius.streamPorts().stream().noneMatch(p -> p.port() == harbourPlain));
                assertThat(answers(held)).as("closed with its listener").isFalse();
            }
        }
    }

    /** Whether one accounting request is answered with a reply that reads (ERROR here: no cluster). */
    private static int nextSession = 0x3000;

    /**
     * Whether one accounting record on {@code device}'s connection, left open, gets a reply: a session of its own in
     * single-connection mode, so the connection stays for the next (RFC 8907 §4.3).
     */
    private static boolean answers(TacacsTestClient device) {
        try {
            device.send(device.acctRequest(
                    nextSession++,
                    io.radiusward.tacacs.codec.Tacacs.FLAG_SINGLE_CONNECT,
                    "task_id=7",
                    "service=shell"));
            return device.receive() != null;
        } catch (IOException e) {
            return false; // closed
        }
    }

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
        } catch (javax.net.ssl.SSLException e) {
            return -1; // no handshake: nothing listens there
        }
    }

    /** The answer's code to one Access-Request over plain TCP; -1 for none. */
    private static int tcp(int port, String user, String password, byte[] secret) {
        return Logins.tcp(port, secret, user, password);
    }

    /** The answer's code to one Access-Request over RadSec with a client certificate for {@code cn}; -1 for none. */
    private static int radsec(int port, String cn, String user, String password) throws Exception {
        return Logins.radsec(port, TestPki.clientContext(pki.client(cn), pki.ca, "TLSv1.3"), user, password);
    }

    /** {@code GET /virtual-servers<path>}'s body. */
    private static String api(RadiusServer radius, String path) throws Exception {
        com.sun.net.httpserver.HttpServer http =
                com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        http.createContext("/virtual-servers", new VirtualServersApi("streams-api-token-1234", radius));
        http.start();
        try (java.net.http.HttpClient client = java.net.http.HttpClient.newHttpClient()) {
            return client.send(
                            java.net.http.HttpRequest.newBuilder(java.net.URI.create("http://127.0.0.1:"
                                            + http.getAddress().getPort() + "/virtual-servers" + path))
                                    .header("Authorization", "Bearer streams-api-token-1234")
                                    .GET()
                                    .build(),
                            java.net.http.HttpResponse.BodyHandlers.ofString())
                    .body();
        } finally {
            http.stop(0);
        }
    }
}

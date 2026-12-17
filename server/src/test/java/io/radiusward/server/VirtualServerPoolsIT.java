/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.Await;
import io.radiusward.testing.TestPki;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * ADR 0074: each virtual server has connection pools of its own. Filling one virtual server's pool refuses its next
 * connection only: {@code default} and the other virtual servers connect as before.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
class VirtualServerPoolsIT {

    private static final byte[] HOTEL = "hotel-secret".getBytes(StandardCharsets.US_ASCII);
    private static final String TOKEN = "an-api-token-of-24-chars";

    @TempDir
    static Path dir;

    static TestPki pki;

    @BeforeAll
    static void certificates() throws Exception {
        pki = new TestPki(dir, "radsec");
    }

    /** RadSec and plain TCP share a virtual server's pool: harbour's is full, default and marina connect. */
    @Test
    void aFullRadsecAndTcpPoolRefusesItsOwnVirtualServersConnectionsOnly() throws Exception {
        Path staff = Files.writeString(dir.resolve("staff"), "nemo    Cleartext-Password := \"arctangent\"\n");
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
                "virtual-server.harbour.radsec.connections", "2",
                "virtual-server.marina.accounting.port", "0",
                "virtual-server.marina.auth.port", "0",
                "virtual-server.marina.tcp.auth.port", "0",
                "virtual-server.marina.tcp.accounting.port", "0"));
        settings.putAll(Map.of(
                "nas.hotel.address", "127.0.0.1",
                "nas.hotel.secret", "hotel-secret",
                "nas.hotel.tcp", "true",
                "nas.hotel.virtual-server", "harbour",
                "nas.venue.radsec", "true",
                "nas.venue.radsec.identity", "venue-1",
                "nas.venue.virtual-server", "harbour",
                "nas.dock.address", "127.0.0.1",
                "nas.dock.secret", "hotel-secret",
                "nas.dock.tcp", "true"));
        settings.put("nas.dock.virtual-server", "marina");
        Config config = Config.of(settings);
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        ServerConfig server =
                UdpAgentTest.config(Duration.ZERO, 1024, dir.resolve("aeron").toString());
        try (RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                        .auth(auth)
                        .handlerFactory(RadiusServer.storeHandler(config, auth))
                        .radsec(RadsecConfig.from(config, "127.0.0.1"))
                        .virtualServers(VirtualServers.from(config, "127.0.0.1", server.listenPort(), 0))
                        .start();
                Socket first = new Socket();
                Socket second = new Socket();
                Socket third = new Socket()) {
            VirtualServers.VirtualServer harbour = radius.virtualServers().named("harbour");
            VirtualServers.VirtualServer marina = radius.virtualServers().named("marina");
            int harbourTcp = radius.streamPort("harbour", "tcp-auth");
            assertThat(radius.pool(harbour, ConnectionPool.STREAMS)).isEqualTo(new RadiusServer.Pool(2, 0, 0));
            assertThat(radius.pool(marina, ConnectionPool.STREAMS).size())
                    .as("not set: the default size")
                    .isEqualTo(ConnectionPool.DEFAULT_SIZE);
            assertThat(radius.pool(marina, ConnectionPool.DTLS))
                    .as("no DTLS listener, no pool")
                    .isNull();

            // two idle connections fill harbour's pool; the third is closed right after accepting
            first.connect(new InetSocketAddress("127.0.0.1", harbourTcp));
            second.connect(new InetSocketAddress("127.0.0.1", harbourTcp));
            Await.until(
                    Duration.ofSeconds(10),
                    "harbour's pool full",
                    () -> radius.pool(harbour, ConnectionPool.STREAMS).open() == 2);
            third.connect(new InetSocketAddress("127.0.0.1", harbourTcp));
            third.setSoTimeout(5_000);
            assertThat(third.getInputStream().read()).as("closed by the server").isEqualTo(-1);
            assertThat(radius.pool(harbour, ConnectionPool.STREAMS)).isEqualTo(new RadiusServer.Pool(2, 2, 1));
            assertThat(radsec(radius.streamPort("harbour", "radsec"), "venue-1", "nemo", "arctangent"))
                    .as("RadSec shares harbour's full pool")
                    .isEqualTo(-1);

            // default's and marina's own pools are untouched
            assertThat(Logins.tcp(radius.tcpPort(true), AuthAgentTest.SECRET, "nemo", "arctangent"))
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(radsec(radius.radsecPort(), "nas-1", "nemo", "arctangent"))
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(Logins.tcp(radius.streamPort("marina", "tcp-auth"), HOTEL, "nemo", "arctangent"))
                    .as("marina decides with default's stores")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(radius.pool(radius.virtualServers().named("default"), ConnectionPool.STREAMS)
                            .refused())
                    .isZero();

            assertThat(radius.stateJson()).contains("\"pools\":{\"radsec\":{\"size\":2,\"open\":2,\"refused\":2}}");
            assertThat(radius.metrics())
                    .contains("radiusward_server_virtual_server_connection_slots{server=\"1\",virtual_server="
                            + "\"harbour\",pool=\"radsec\"} 2")
                    .contains("radiusward_server_virtual_server_connections{server=\"1\",virtual_server="
                            + "\"harbour\",pool=\"radsec\"} 2")
                    .contains("radiusward_server_virtual_server_connections_refused_total{server=\"1\","
                            + "virtual_server=\"harbour\",pool=\"radsec\"} 2");
            assertThat(api(radius, "/harbour"))
                    .contains("\"pools\":[{\"pool\":\"radsec\",\"size\":2,\"open\":2,\"refused\":2}]");

            // a slot freed is taken again
            first.close();
            Await.until(
                    Duration.ofSeconds(10),
                    "a slot of harbour's free",
                    () -> radius.pool(harbour, ConnectionPool.STREAMS).open() == 1);
            assertThat(Logins.tcp(harbourTcp, HOTEL, "nemo", "arctangent"))
                    .as("hotel's entry on harbour's port, which decides with default's stores")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);

            // S2: a reload resizes the pool; the table stays
            Map<String, String> grown = new HashMap<>(settings);
            grown.put("virtual-server.harbour.radsec.connections", "3");
            radius.reload(Config.of(grown));
            assertThat(radius.pool(harbour, ConnectionPool.STREAMS).size()).isEqualTo(3);
            try (Socket fourth = new Socket();
                    Socket fifth = new Socket();
                    Socket sixth = new Socket()) {
                fourth.connect(new InetSocketAddress("127.0.0.1", harbourTcp));
                fifth.connect(new InetSocketAddress("127.0.0.1", harbourTcp));
                Await.until(
                        Duration.ofSeconds(10),
                        "three in harbour's grown pool, where two were the most",
                        () -> radius.pool(harbour, ConnectionPool.STREAMS).open() == 3);

                Map<String, String> shrunk = new HashMap<>(settings);
                shrunk.put("virtual-server.harbour.radsec.connections", "1");
                radius.reload(Config.of(shrunk));
                assertThat(radius.pool(harbour, ConnectionPool.STREAMS))
                        .as("shrunk below its open connections: they stay")
                        .extracting(RadiusServer.Pool::size, RadiusServer.Pool::open)
                        .containsExactly(1, 3);
                long refused = radius.pool(harbour, ConnectionPool.STREAMS).refused();
                sixth.connect(new InetSocketAddress("127.0.0.1", harbourTcp));
                sixth.setSoTimeout(5_000);
                assertThat(sixth.getInputStream().read())
                        .as("no new one until they fall below it")
                        .isEqualTo(-1);
                assertThat(radius.pool(harbour, ConnectionPool.STREAMS).refused())
                        .isEqualTo(refused + 1);
                assertThat(radius.metrics())
                        .contains("radiusward_server_virtual_server_connection_slots{server=\"1\",virtual_server="
                                + "\"harbour\",pool=\"radsec\"} 1");
            }
        }
    }

    /** DTLS associations: harbour's pool of one is full, a second association is refused, default's is made. */
    @Test
    void aFullDtlsPoolRefusesItsOwnVirtualServersAssociationsOnly() throws Exception {
        Path staff = Files.writeString(dir.resolve("staff-dtls"), "nemo    Cleartext-Password := \"arctangent\"\n");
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
                "virtual-server.harbour.dtls.associations", "1",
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
                .start()) {
            VirtualServers.VirtualServer harbour = radius.virtualServers().named("harbour");
            int harbourDtls = radius.streamPort("harbour", "dtls");
            List<DtlsClient> open = new ArrayList<>();
            try {
                DtlsClient held =
                        new DtlsClient(harbourDtls, TestPki.clientContext(pki.client("venue-1"), pki.ca, "DTLS"));
                open.add(held);
                held.send(AuthAgentTest.accessRequest(1, "nemo", "arctangent", DtlsIT.DTLS));
                assertThat(held.receive(5_000))
                        .as("the first association is made")
                        .isNotNull();
                assertThat(radius.pool(harbour, ConnectionPool.DTLS)).isEqualTo(new RadiusServer.Pool(1, 1, 0));

                assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> open.add(new DtlsClient(
                                harbourDtls, TestPki.clientContext(pki.client("venue-1"), pki.ca, "DTLS")))))
                        .as("harbour's pool is full: its ClientHello is dropped, no handshake")
                        .isNotNull();
                assertThat(radius.pool(harbour, ConnectionPool.DTLS).refused()).isPositive();

                try (DtlsClient local =
                        new DtlsClient(radius.dtlsPort(), TestPki.clientContext(pki.client("nas-1"), pki.ca, "DTLS"))) {
                    local.send(AuthAgentTest.accessRequest(3, "nemo", "arctangent", DtlsIT.DTLS));
                    byte[] answer = local.receive(5_000);
                    assertThat(answer).as("default's own pool").isNotNull();
                    assertThat(answer[0] & 0xFF).isEqualTo(RadiusCode.ACCESS_ACCEPT);
                }
                assertThat(radius.stateJson()).contains("\"pools\":{\"dtls\":{\"size\":1,\"open\":1,\"refused\":");
            } finally {
                open.forEach(DtlsClient::close);
            }

            // S2: a reload adds a virtual server with a DTLS socket, and its pool with it, in the same table
            Map<String, String> added = new HashMap<>(settings);
            added.put("virtual-server.marina.accounting.port", "0");
            added.put("virtual-server.marina.auth.port", "0");
            added.put("virtual-server.marina.dtls.port", "0");
            added.put("virtual-server.marina.dtls.associations", "2");
            radius.reload(Config.of(added));
            VirtualServers.VirtualServer marina = radius.virtualServers().named("marina");
            assertThat(radius.pool(marina, ConnectionPool.DTLS).size()).isEqualTo(2);
            Await.until(
                    Duration.ofSeconds(10), "marina's DTLS socket open", () -> radius.streamPort("marina", "dtls") > 0);
            RadsecAgent agent = radius.radsecAgent();
            long accepted = agent.getDtls(RadsecAgent.Counter.CONNECTIONS_ACCEPTED);
            long refused = agent.getDtls(RadsecAgent.Counter.NAS_REFUSED);
            try (DtlsClient venue = new DtlsClient(
                    radius.streamPort("marina", "dtls"),
                    TestPki.clientContext(pki.client("venue-1"), pki.ca, "DTLS"))) {
                venue.send(AuthAgentTest.accessRequest(4, "nemo", "arctangent", DtlsIT.DTLS));
            } catch (Exception e) {
                // no answer: venue is harbour's entry
            }
            Await.until(
                    Duration.ofSeconds(10),
                    "venue's ClientHello on marina's new socket, refused before a slot: no entry of marina's yet",
                    () -> agent.getDtls(RadsecAgent.Counter.NAS_REFUSED) > refused); // once per retransmission
            assertThat(agent.getDtls(RadsecAgent.Counter.CONNECTIONS_ACCEPTED)).isEqualTo(accepted);
            assertThat(radius.pool(marina, ConnectionPool.DTLS))
                    .as("its pool, empty")
                    .isEqualTo(new RadiusServer.Pool(2, 0, 0));
        }
    }

    /** TACACS+: harbour's pool of one holds an idle connection; its next is closed, default's device connects. */
    @Test
    void aFullTacacsPoolRefusesItsOwnVirtualServersConnectionsOnly() throws Exception {
        Map<String, String> settings = new HashMap<>(Map.of(
                "tacacs.enabled", "true",
                "tacacs.plain.port", "0",
                "tacacs.auth.timeout", "500ms",
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", "radius-secret",
                "nas.local.tacacs.key", "default-key",
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.tacacs.plain.port", "0",
                "virtual-server.harbour.tacacs.connections", "1"));
        settings.putAll(Map.of(
                "nas.hotel.address", "127.0.0.1",
                "nas.hotel.secret", "hotel-secret",
                "nas.hotel.tacacs.key", "harbour-key",
                "nas.hotel.virtual-server", "harbour"));
        Config config = Config.of(settings);
        ServerConfig server = UdpAgentTest.config(
                Duration.ZERO, 1024, dir.resolve("aeron-tacacs").toString());
        try (RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                        .tacacs(TacacsConfig.from(config, "127.0.0.1"))
                        .virtualServers(VirtualServers.from(config, "127.0.0.1", server.listenPort(), -1))
                        .start();
                Socket held = new Socket();
                Socket refused = new Socket()) {
            VirtualServers.VirtualServer harbour = radius.virtualServers().named("harbour");
            int harbourPlain = radius.streamPort("harbour", "tacacs-plain");
            held.connect(new InetSocketAddress("127.0.0.1", harbourPlain));
            Await.until(
                    Duration.ofSeconds(10),
                    "harbour's pool full",
                    () -> radius.pool(harbour, ConnectionPool.TACACS).open() == 1);
            refused.connect(new InetSocketAddress("127.0.0.1", harbourPlain));
            refused.setSoTimeout(5_000);
            assertThat(refused.getInputStream().read())
                    .as("closed by the server")
                    .isEqualTo(-1);
            assertThat(radius.pool(harbour, ConnectionPool.TACACS)).isEqualTo(new RadiusServer.Pool(1, 1, 1));

            try (TacacsTestClient local = TacacsTestClient.plain(radius.tacacsPort(false), "default-key")) {
                local.send(local.acctRequest(0x2002, 0, "task_id=7", "service=shell"));
                assertThat(local.receive()).as("default's own pool: answered").isNotNull();
            }
            assertThat(radius.stateJson()).contains("\"pools\":{\"tacacs\":{\"size\":1,\"open\":1,\"refused\":1}}");
        }
    }

    /** The answer's code to one Access-Request over RadSec with a client certificate for {@code cn}; -1 for none. */
    private static int radsec(int port, String cn, String user, String password) throws Exception {
        return Logins.radsec(port, TestPki.clientContext(pki.client(cn), pki.ca, "TLSv1.3"), user, password);
    }

    /** {@code GET /virtual-servers<path>}'s body. */
    private static String api(RadiusServer radius, String path) throws Exception {
        HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        http.createContext("/virtual-servers", new VirtualServersApi(TOKEN, radius));
        http.start();
        try (HttpClient client = HttpClient.newHttpClient()) {
            return client.send(
                            HttpRequest.newBuilder(URI.create("http://127.0.0.1:"
                                            + http.getAddress().getPort() + "/virtual-servers" + path))
                                    .header("Authorization", "Bearer " + TOKEN)
                                    .GET()
                                    .build(),
                            HttpResponse.BodyHandlers.ofString())
                    .body();
        } finally {
            http.stop(0);
        }
    }
}

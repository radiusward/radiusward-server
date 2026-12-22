/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.Await;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Virtual servers on ports of their own (ADR 0074, V1): logins decided with each one's NAS entries, and the API. */
class VirtualServersIT {

    private static final String TOKEN = "a-config-token-of-16";

    @TempDir
    Path dir;

    /** A reply and the port it came from, or {@code null} when none came. */
    private record Reply(byte[] packet, int fromPort) {}

    private static Reply exchange(byte[] request, int port) throws Exception {
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        try (DatagramSocket nas = new DatagramSocket(new InetSocketAddress(loopback, 0))) {
            nas.setSoTimeout(1_500);
            nas.send(new DatagramPacket(request, request.length, loopback, port));
            byte[] in = new byte[4096];
            DatagramPacket p = new DatagramPacket(in, in.length);
            try {
                nas.receive(p);
            } catch (SocketTimeoutException e) {
                return null;
            }
            return new Reply(Arrays.copyOf(in, p.getLength()), p.getPort());
        }
    }

    @Test
    void eachVirtualServerDecidesWithItsOwnNasEntriesOnItsOwnPorts() throws Exception {
        Path users = Files.writeString(dir.resolve("users"), "nemo    Cleartext-Password := \"arctangent\"\n");
        String secret = new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII);
        Map<String, String> settings = new HashMap<>(Map.of(
                "auth.stores", "local",
                "auth.store.local.type", "file",
                "auth.store.local.path", users.toString(),
                "auth.plugins.dir", dir.resolve("no-plugins").toString(),
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.auth.port", "0",
                "virtual-server.marina.accounting.port", "0",
                "virtual-server.marina.auth.port", "0"));
        settings.putAll(Map.of(
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", secret,
                "nas.hotel.address", "127.0.0.1",
                "nas.hotel.secret", "another-secret",
                "nas.hotel.virtual-server", "harbour",
                "nas.pier.address", "192.0.2.9",
                "nas.pier.secret", secret,
                "nas.pier.virtual-server", "marina"));
        Config config = Config.of(settings);
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        ServerConfig server =
                UdpAgentTest.config(Duration.ZERO, 1024, dir.resolve("aeron").toString());
        try (RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(config, auth))
                .virtualServers(VirtualServers.from(config, server.listenHost(), server.listenPort(), 0))
                .start()) {
            int defaultPort = radius.authPort("default");
            int harbourPort = radius.authPort("harbour");
            int marinaPort = radius.authPort("marina");
            assertThat(defaultPort).isEqualTo(radius.authPort());
            assertThat(java.util.Set.of(defaultPort, harbourPort, marinaPort)).hasSize(3);

            byte[] withDefaultsSecret = AuthAgentTest.accessRequest(1, "arctangent", true, false);
            Reply onDefault = exchange(withDefaultsSecret, defaultPort);
            AuthAgentTest.assertSignedReplyTo(onDefault.packet(), withDefaultsSecret, RadiusCode.ACCESS_ACCEPT);

            byte[] withHarboursSecret = AuthAgentTest.accessRequest(
                    2, "arctangent", true, false, "another-secret".getBytes(StandardCharsets.US_ASCII));
            Reply onHarbour = exchange(withHarboursSecret, harbourPort);
            AuthAgentTest.assertSignedReplyTo(
                    onHarbour.packet(),
                    withHarboursSecret,
                    RadiusCode.ACCESS_ACCEPT,
                    "another-secret".getBytes(StandardCharsets.US_ASCII));
            assertThat(onHarbour.fromPort())
                    .as("the reply leaves from harbour's socket")
                    .isEqualTo(harbourPort);

            assertThat(exchange(withDefaultsSecret, harbourPort))
                    .as("on harbour's port the address is harbour's entry, with its own secret")
                    .isNull();
            assertThat(exchange(withHarboursSecret, defaultPort))
                    .as("and the other way round")
                    .isNull();
            assertThat(exchange(AuthAgentTest.accessRequest(3, "arctangent", true, false), marinaPort))
                    .as("marina has no entry for this address")
                    .isNull();

            VirtualServerStats counters = radius.virtualServerStats();
            assertThat(counters.access(1)).isEqualTo(2);
            assertThat(counters.unknownNas(2)).isEqualTo(1);
            assertThat(radius.stateJson())
                    .contains("\"virtualServers\":{\"default\":")
                    .contains("\"harbour\":{\"source\":\"file\"")
                    .contains("\"port\":" + harbourPort);
            assertThat(radius.metrics())
                    .contains("radiusward_server_virtual_server_requests_total{server=\"1\",virtual_server=\"harbour\","
                            + "socket=\"auth\"} 2")
                    .contains("radiusward_server_virtual_server_unknown_nas_total{server=\"1\",virtual_server="
                            + "\"marina\"} 1");

            HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            http.createContext("/virtual-servers", new VirtualServersApi(TOKEN, radius));
            http.start();
            try (HttpClient client = HttpClient.newHttpClient()) {
                String base = "http://127.0.0.1:" + http.getAddress().getPort() + "/virtual-servers";
                assertThat(get(client, base, null).statusCode()).isEqualTo(401);
                HttpResponse<String> list = get(client, base, TOKEN);
                assertThat(list.statusCode()).isEqualTo(200);
                assertThat(list.body())
                        .startsWith("{\"transports\":{\"auth\":true,\"radsec\":false,\"dtls\":false,\"tcp\":false,"
                                + "\"tacacs\":false},\"virtualServers\":[{\"name\":\"default\"")
                        .contains("{\"name\":\"harbour\",\"source\":\"file\"")
                        .contains("{\"socket\":\"auth\",\"transport\":\"udp\",\"port\":" + harbourPort
                                + ",\"state\":\"listening\",\"requests\":2}")
                        .contains("\"nas\":[{\"name\":\"hotel\"}]")
                        .doesNotContain("another-secret");
                HttpResponse<String> one = get(client, base + "/marina", TOKEN);
                assertThat(one.body())
                        .startsWith("{\"name\":\"marina\"")
                        .contains("\"nas\":[{\"name\":\"pier\"}]")
                        .as("what it decides with: default's as built; started without its settings, so no more")
                        .contains("\"authentication\":{\"settings\":\"default\",\"stores\":[\"local\"],"
                                + "\"storeDetails\":[{\"name\":\"local\",\"type\":\"\",\"pap\":true,\"chap\":false,"
                                + "\"mschap\":false}],\"eap\":{\"methods\":[\"md5\"],\"trustedCas\":[],\"peapInner\":[],\"ttlsInner\":[],\"tlsVersions\":[]},\"pools\":[],"
                                + "\"counters\":[],\"rules\":false}");
                assertThat(get(client, base + "/nope", TOKEN).statusCode()).isEqualTo(404);
            } finally {
                http.stop(0);
            }

            // a fault inside the API is a 500 with a line in the log, not a connection that just ends
            HttpServer failing = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            failing.createContext(
                    "/virtual-servers",
                    new VirtualServersApi(
                            ApiTokens.of(
                                    "config.api.token",
                                    TOKEN,
                                    faultAfterStart(VirtualServers.from(
                                            config.with(Map.of(
                                                    "virtual-server.harbour.api.token", "a-harbour-token-of-16")),
                                            server.listenHost(),
                                            server.listenPort(),
                                            0))),
                            radius));
            failing.start();
            try (HttpClient client = HttpClient.newHttpClient()) {
                HttpResponse<String> failed = get(
                        client,
                        "http://127.0.0.1:" + failing.getAddress().getPort() + "/virtual-servers",
                        "a-harbour-token-of-16");
                assertThat(failed.statusCode()).isEqualTo(500);
                assertThat(failed.body())
                        .contains("the RADIUS server's log has why")
                        .doesNotContain("a fault of ours");
            } finally {
                failing.stop(0);
            }

            // V4c: harbour's own token sees harbour only
            VirtualServers withToken = VirtualServers.from(
                    config.with(Map.of("virtual-server.harbour.api.token", "a-harbour-token-of-16")),
                    server.listenHost(),
                    server.listenPort(),
                    0);
            http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            http.createContext(
                    "/virtual-servers",
                    new VirtualServersApi(ApiTokens.of("config.api.token", TOKEN, withToken), radius));
            http.start();
            try (HttpClient client = HttpClient.newHttpClient()) {
                String base = "http://127.0.0.1:" + http.getAddress().getPort() + "/virtual-servers";
                HttpResponse<String> own = get(client, base, "a-harbour-token-of-16");
                assertThat(own.body())
                        .contains("\"virtualServers\":[{\"name\":\"harbour\"")
                        .doesNotContain("marina");
                assertThat(get(client, base + "/marina", "a-harbour-token-of-16")
                                .statusCode())
                        .as("another's is as unknown as none")
                        .isEqualTo(404);
                assertThat(get(client, base + "/harbour", "a-harbour-token-of-16")
                                .statusCode())
                        .isEqualTo(200);
                assertThat(get(client, base, TOKEN).body()).contains("\"name\":\"marina\"");
                assertThat(get(client, base, "BEARER", TOKEN).statusCode())
                        .as("the scheme's name in any case")
                        .isEqualTo(200);
                HttpResponse<String> post = client.send(
                        HttpRequest.newBuilder(URI.create(base))
                                .header("Authorization", "Bearer " + TOKEN)
                                .POST(HttpRequest.BodyPublishers.noBody())
                                .build(),
                        HttpResponse.BodyHandlers.ofString());
                assertThat(post.statusCode())
                        .as("writes need the configuration database (V6c)")
                        .isEqualTo(409);
                assertThat(post.body()).contains("no configuration database (config.sql.url)");
                for (String[] write : new String[][] {
                    {"POST", base},
                    {"DELETE", base + "/harbour"},
                    {"POST", base + "/harbour/secret/rotate"},
                    {"POST", base + "/harbour/ports/1812/close"}
                }) {
                    HttpResponse<String> scoped = client.send(
                            HttpRequest.newBuilder(URI.create(write[1]))
                                    .header("Authorization", "Bearer a-harbour-token-of-16")
                                    .method(write[0], HttpRequest.BodyPublishers.noBody())
                                    .build(),
                            HttpResponse.BodyHandlers.ofString());
                    assertThat(scoped.statusCode())
                            .as("a virtual server's own token reads only: " + write[0] + " " + write[1])
                            .isEqualTo(403);
                }
            } finally {
                http.stop(0);
            }

            Map<String, String> moved = new HashMap<>(settings);
            moved.put("nas.pier.address", "127.0.0.1");
            radius.reload(Config.of(moved));
            byte[] afterReload = AuthAgentTest.accessRequest(4, "arctangent", true, false);
            AuthAgentTest.assertSignedReplyTo(
                    exchange(afterReload, marinaPort).packet(), afterReload, RadiusCode.ACCESS_ACCEPT);
        }
    }

    private static HttpResponse<String> post(HttpClient client, String url, String token) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).POST(HttpRequest.BodyPublishers.noBody());
        if (token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        return client.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static HttpResponse<String> get(HttpClient client, String url, String token) throws Exception {
        return get(client, url, "Bearer", token);
    }

    private static HttpResponse<String> get(HttpClient client, String url, String scheme, String token)
            throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).GET();
        if (token != null) {
            b.header("Authorization", scheme + " " + token);
        }
        return client.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    /**
     * V2a: harbour decides with identity stores and a reject delay of its own, marina with default's; a login is
     * decided by the stores of the virtual server whose port it reached.
     */
    @Test
    void aVirtualServerWithAuthSettingsOfItsOwnDecidesWithThemOnly() throws Exception {
        Path staff = Files.writeString(dir.resolve("staff"), "nemo    Cleartext-Password := \"arctangent\"\n");
        Path guests = Files.writeString(dir.resolve("guests"), "guest-1 Cleartext-Password := \"harbour-pass\"\n");
        String secret = new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII);
        Map<String, String> settings = new HashMap<>(Map.ofEntries(
                Map.entry("server.id", "1"),
                Map.entry("server.listen.host", "127.0.0.1"),
                Map.entry("server.listen.port", "0"),
                Map.entry("server.aeron.dir", dir.resolve("aeron").toString()),
                Map.entry("cluster.members", "localhost"),
                Map.entry("cluster.base.port", Integer.toString(io.radiusward.testing.Ports.freePortBase(1))),
                Map.entry("server.auth.enabled", "true"),
                Map.entry("server.auth.port", "0"),
                Map.entry("auth.stores", "staff"),
                Map.entry("auth.store.staff.type", "file"),
                Map.entry("auth.store.staff.path", staff.toString()),
                Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                Map.entry("auth.reject.delay", "1s"),
                Map.entry("virtual-server.harbour.accounting.port", "0"),
                Map.entry("virtual-server.harbour.auth.port", "0"),
                Map.entry("virtual-server.harbour.auth.stores", "guests"),
                Map.entry("virtual-server.harbour.auth.store.guests.type", "file"),
                Map.entry("virtual-server.harbour.auth.store.guests.path", guests.toString()),
                Map.entry("virtual-server.harbour.auth.reject.delay", "0s"),
                Map.entry("virtual-server.harbour.auth.store.guests.chap", "true"),
                Map.entry("virtual-server.harbour.auth.totp.digits", "8"),
                Map.entry("virtual-server.marina.accounting.port", "0"),
                Map.entry("virtual-server.marina.auth.port", "0")));
        settings.putAll(Map.of(
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", secret,
                "nas.hotel.address", "127.0.0.1",
                "nas.hotel.secret", secret,
                "nas.hotel.virtual-server", "harbour",
                "nas.pier.address", "127.0.0.1",
                "nas.pier.secret", secret,
                "nas.pier.virtual-server", "marina"));
        Config config = Config.of(settings);
        try (RadiusServer radius = RadiusServer.fromConfig(config, NasRegistry.from(config), AuthPlugins.NONE)) {
            radius.authLog(
                    config.with(Map.of("auth.log.dir", dir.resolve("auth-log").toString()))); // V4
            int defaultPort = radius.authPort("default");
            int harbourPort = radius.authPort("harbour");
            int marinaPort = radius.authPort("marina");

            assertThat(decide(harbourPort, "guest-1", "harbour-pass")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
            String metrics = radius.metrics();
            io.radiusward.common.management.PrometheusWriter.validate(metrics);
            assertThat(metrics)
                    .as("harbour's own store, in the same family as default's")
                    .contains("radiusward_server_store_lookups_total{server=\"1\",virtual_server=\"harbour\","
                            + "store=\"guests\",result=\"found\"} 1")
                    .contains("radiusward_server_store_lookup_seconds_count{server=\"1\",virtual_server=\"harbour\","
                            + "store=\"guests\"} 1");
            long started = System.nanoTime();
            assertThat(decide(harbourPort, "nemo", "arctangent"))
                    .as("default's user is unknown to harbour's own store")
                    .isEqualTo(RadiusCode.ACCESS_REJECT);
            assertThat(Duration.ofNanos(System.nanoTime() - started))
                    .as("harbour's own reject delay, 0s")
                    .isLessThan(Duration.ofMillis(700));
            assertThat(decide(defaultPort, "nemo", "arctangent")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(radius.metrics())
                    .as(
                            "decided per virtual server: harbour's guest and default's nemo, accepted; nemo on harbour, rejected")
                    .contains("radiusward_server_virtual_server_access_results_total{server=\"1\","
                            + "virtual_server=\"harbour\",result=\"accepted\"} 1")
                    .contains("radiusward_server_virtual_server_access_results_total{server=\"1\","
                            + "virtual_server=\"harbour\",result=\"rejected\"} 1")
                    .contains("radiusward_server_virtual_server_access_results_total{server=\"1\","
                            + "virtual_server=\"default\",result=\"accepted\"} 1");
            assertThat(radius.metrics())
                    .as("default's store, as before: no virtual_server label")
                    .contains("radiusward_server_store_lookups_total{server=\"1\",store=\"staff\",result=\"found\"} 1");
            started = System.nanoTime();
            assertThat(decide(defaultPort, "guest-1", "harbour-pass"))
                    .as("harbour's guest is unknown to default")
                    .isEqualTo(RadiusCode.ACCESS_REJECT);
            assertThat(Duration.ofNanos(System.nanoTime() - started))
                    .as("default's reject delay, 1s")
                    .isGreaterThanOrEqualTo(Duration.ofMillis(900));
            assertThat(decide(marinaPort, "nemo", "arctangent"))
                    .as("marina has no settings of its own: default's")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            for (int i = 0; i < 20; i++) { // the workers' caches of the two handlers never mix
                assertThat(decide(
                                i % 2 == 0 ? harbourPort : defaultPort,
                                i % 2 == 0 ? "guest-1" : "nemo",
                                i % 2 == 0 ? "harbour-pass" : "arctangent"))
                        .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            }

            Await.until(Duration.ofSeconds(5), "the authentication log written", () -> {
                try (var files = Files.list(dir.resolve("auth-log"))) {
                    return files.flatMap(f -> {
                                        try {
                                            return Files.readAllLines(f).stream();
                                        } catch (java.io.IOException e) {
                                            return java.util.stream.Stream.of();
                                        }
                                    })
                                    .count()
                            >= 25; // every login of this test, each decided
                } catch (java.io.IOException e) {
                    return false;
                }
            });
            List<String> lines;
            try (var files = Files.list(dir.resolve("auth-log"))) {
                lines = files.flatMap(f -> {
                            try {
                                return Files.readAllLines(f).stream();
                            } catch (java.io.IOException e) {
                                throw new java.io.UncheckedIOException(e);
                            }
                        })
                        .toList();
            }
            assertThat(lines)
                    .filteredOn(l -> l.contains("\"nas\":\"hotel\"")) // harbour's entry
                    .as("harbour's logins name it in the authentication log (V4)")
                    .isNotEmpty()
                    .allMatch(l -> l.contains("\"virtualServer\":\"harbour\",\"nas\":\"hotel\""));
            assertThat(lines)
                    .filteredOn(l -> l.contains("\"nas\":\"local\""))
                    .as("default's as before")
                    .isNotEmpty()
                    .noneMatch(l -> l.contains("virtualServer"));

            RadiusServer.Authentication harbourAuth = radius.authentication(1);
            assertThat(harbourAuth.own()).isTrue();
            assertThat(harbourAuth.storeDetails())
                    .as("its own store, with the methods it allows")
                    .containsExactly(new RadiusServer.Authentication.Store(
                            "guests", "file", true, false, null, guests.toString()));
            assertThat(harbourAuth.rejectDelayMillis()).isZero();
            assertThat(harbourAuth.totpDigits()).as("its own auth.totp.*").isEqualTo(8);
            RadiusServer.Authentication marinaAuth = radius.authentication(2);
            assertThat(marinaAuth.own()).isFalse();
            assertThat(marinaAuth.stores()).containsExactly("staff");
            assertThat(marinaAuth.rejectDelayMillis()).as("default's").isEqualTo(1000);
            assertThat(marinaAuth.totpDigits()).isEqualTo(6);
            assertThat(radius.stateJson())
                    .contains("\"harbour\":{\"source\":\"file\"")
                    .contains("\"authentication\":\"own\"");

            Files.writeString(guests, "guest-2 Cleartext-Password := \"other\"\n");
            radius.reload(Config.of(settings));
            assertThat(decide(harbourPort, "guest-2", "other"))
                    .as("its own stores reload too")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);

            Map<String, String> without = new HashMap<>(settings);
            without.keySet().removeIf(k -> k.startsWith("virtual-server.harbour.auth.") && !k.endsWith(".auth.port"));
            radius.reload(Config.of(without)); // gives them up without a restart (V5f)
            assertThat(radius.authentication(1).own()).isFalse();
            assertThat(decide(harbourPort, "guest-2", "other"))
                    .as("its own store is gone")
                    .isEqualTo(RadiusCode.ACCESS_REJECT);
            assertThat(decide(harbourPort, "nemo", "arctangent"))
                    .as("default's users log in on it now")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
        }
    }

    private static int decide(int port, String user, String password) {
        int code = Logins.pap(port, AuthAgentTest.SECRET, user, password);
        assertThat(code).as("an answer from port " + port).isNotEqualTo(-1);
        return code;
    }

    /**
     * V2b: default proxies partner.example, harbour only its own hotel.example, marina has proxy settings of its own
     * with proxying off: a realm goes where the virtual server whose port the request reached sends it, or nowhere.
     */
    @Test
    void aVirtualServerWithRealmsOfItsOwnProxiesToItsOwnHomeServersOnly() throws Exception {
        FakeHomeServer partner = new FakeHomeServer("secret-p");
        FakeHomeServer hotel = new FakeHomeServer("secret-h");
        try {
            Path staff = Files.writeString(dir.resolve("staff"), "nemo    Cleartext-Password := \"arctangent\"\n");
            String secret = new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII);
            Map<String, String> settings = new HashMap<>(Map.ofEntries(
                    Map.entry("server.id", "1"),
                    Map.entry("server.listen.host", "127.0.0.1"),
                    Map.entry("server.listen.port", "0"),
                    Map.entry("server.aeron.dir", dir.resolve("aeron").toString()),
                    Map.entry("cluster.members", "localhost"),
                    Map.entry("cluster.base.port", Integer.toString(io.radiusward.testing.Ports.freePortBase(1))),
                    Map.entry("server.auth.enabled", "true"),
                    Map.entry("server.auth.port", "0"),
                    Map.entry("auth.stores", "staff"),
                    Map.entry("auth.store.staff.type", "file"),
                    Map.entry("auth.store.staff.path", staff.toString()),
                    Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                    Map.entry("auth.reject.delay", "0s"),
                    Map.entry("proxy.enabled", "true"),
                    Map.entry("home.p.address", "127.0.0.1:" + partner.port()),
                    Map.entry("home.p.secret", "secret-p"),
                    Map.entry("pool.partner.servers", "p"),
                    Map.entry("realm.partner.name", "partner.example"),
                    Map.entry("realm.partner.pool", "partner")));
            settings.putAll(Map.ofEntries(
                    Map.entry("virtual-server.harbour.accounting.port", "0"),
                    Map.entry("virtual-server.harbour.auth.port", "0"),
                    Map.entry("virtual-server.harbour.proxy.enabled", "true"),
                    Map.entry("virtual-server.harbour.home.h.address", "127.0.0.1:" + hotel.port()),
                    Map.entry("virtual-server.harbour.home.h.secret", "secret-h"),
                    Map.entry("virtual-server.harbour.pool.hotel.servers", "h"),
                    Map.entry("virtual-server.harbour.realm.hotel.name", "hotel.example"),
                    Map.entry("virtual-server.harbour.realm.hotel.pool", "hotel"),
                    Map.entry("virtual-server.marina.accounting.port", "0"),
                    Map.entry("virtual-server.marina.auth.port", "0"),
                    Map.entry("virtual-server.marina.proxy.enabled", "false"),
                    Map.entry("nas.local.address", "127.0.0.1"),
                    Map.entry("nas.local.secret", secret),
                    Map.entry("nas.hotel.address", "127.0.0.1"),
                    Map.entry("nas.hotel.secret", secret),
                    Map.entry("nas.hotel.virtual-server", "harbour"),
                    Map.entry("nas.pier.address", "127.0.0.1"),
                    Map.entry("nas.pier.secret", secret),
                    Map.entry("nas.pier.virtual-server", "marina")));
            Config config = Config.of(settings);
            try (RadiusServer radius = RadiusServer.fromConfig(config, NasRegistry.from(config), AuthPlugins.NONE)) {
                int defaultPort = radius.authPort("default");
                int harbourPort = radius.authPort("harbour");
                int marinaPort = radius.authPort("marina");

                assertThat(decide(harbourPort, "anna@hotel.example", "x")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
                assertThat(hotel.requests).extracting(FakeHomeServer.Seen::user).containsExactly("anna@hotel.example");
                assertThat(decide(harbourPort, "bob@partner.example", "x"))
                        .as("default's realm is not harbour's: decided here, an unknown user")
                        .isEqualTo(RadiusCode.ACCESS_REJECT);

                assertThat(decide(defaultPort, "bob@partner.example", "x")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
                assertThat(partner.requests)
                        .extracting(FakeHomeServer.Seen::user)
                        .containsExactly("bob@partner.example");
                assertThat(decide(defaultPort, "anna@hotel.example", "x"))
                        .as("harbour's realm is not default's")
                        .isEqualTo(RadiusCode.ACCESS_REJECT);

                assertThat(decide(marinaPort, "bob@partner.example", "x"))
                        .as("marina proxies nothing, whatever default does")
                        .isEqualTo(RadiusCode.ACCESS_REJECT);
                assertThat(partner.requests).hasSize(1);
                assertThat(hotel.requests).hasSize(1);

                assertThat(radius.proxying(0))
                        .isEqualTo(new RadiusServer.Proxying("default", List.of("partner.example")));
                assertThat(radius.proxying(1)).isEqualTo(new RadiusServer.Proxying("own", List.of("hotel.example")));
                assertThat(radius.proxying(2)).isEqualTo(new RadiusServer.Proxying("none", List.of()));
                assertThat(radius.metrics()).contains("home=\"p\"").contains("home=\"h\"");
            }

            Map<String, String> twice = new HashMap<>(settings);
            twice.put("virtual-server.harbour.home.p.address", "127.0.0.1:1");
            twice.put("virtual-server.harbour.home.p.secret", "s");
            assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> VirtualServerProxy.from(
                            Config.of(twice), VirtualServers.from(Config.of(twice), "127.0.0.1", 0, 0))))
                    .hasMessageContaining("home server names are unique across virtual servers");
        } finally {
            partner.close();
            hotel.close();
        }
    }

    /** V2c: during a rotation both secrets log in, each answered with its own; after the end only the new one. */
    @Test
    void aRotatedSecretKeepsWorkingUntilItsEnd() throws Exception {
        Path users = Files.writeString(dir.resolve("users"), "nemo    Cleartext-Password := \"arctangent\"\n");
        byte[] old = AuthAgentTest.SECRET;
        byte[] fresh = "the-new-secret".getBytes(StandardCharsets.US_ASCII);
        Map<String, String> settings = new HashMap<>(Map.ofEntries(
                Map.entry("server.id", "1"),
                Map.entry("server.listen.host", "127.0.0.1"),
                Map.entry("server.listen.port", "0"),
                Map.entry("server.aeron.dir", dir.resolve("aeron").toString()),
                Map.entry("cluster.members", "localhost"),
                Map.entry("cluster.base.port", Integer.toString(io.radiusward.testing.Ports.freePortBase(1))),
                Map.entry("server.auth.enabled", "true"),
                Map.entry("server.auth.port", "0"),
                Map.entry("auth.stores", "local"),
                Map.entry("auth.store.local.type", "file"),
                Map.entry("auth.store.local.path", users.toString()),
                Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                Map.entry("auth.reject.delay", "0s"),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "the-new-secret"),
                Map.entry("nas.local.secret.previous", new String(old, StandardCharsets.US_ASCII)),
                Map.entry(
                        "nas.local.secret.previous.until",
                        java.time.Instant.now().plusSeconds(3600).toString())));
        Config config = Config.of(settings);
        try (RadiusServer radius = RadiusServer.fromConfig(config, NasRegistry.from(config), AuthPlugins.NONE)) {
            int port = radius.authPort();
            byte[] withOld = AuthAgentTest.accessRequest(1, "nemo", "arctangent", old);
            AuthAgentTest.assertSignedReplyTo(exchange(withOld, port).packet(), withOld, RadiusCode.ACCESS_ACCEPT, old);
            byte[] withNew = AuthAgentTest.accessRequest(2, "nemo", "arctangent", fresh);
            AuthAgentTest.assertSignedReplyTo(
                    exchange(withNew, port).packet(), withNew, RadiusCode.ACCESS_ACCEPT, fresh);
            assertThat(exchange(
                            AuthAgentTest.accessRequest(
                                    3, "nemo", "arctangent", "neither".getBytes(StandardCharsets.US_ASCII)),
                            port))
                    .isNull();
            assertThat(radius.stateJson())
                    .contains("\"rotations\":{\"local\":{\"previousUntil\":")
                    .contains("\"previousAccepted\":true,\"withPrevious\":1,\"withCurrent\":1");
            assertThat(radius.metrics())
                    .contains(
                            "radiusward_server_rotation_requests_total{server=\"1\",nas=\"local\",secret=\"previous\"} 1");

            Map<String, String> ended = new HashMap<>(settings);
            ended.put(
                    "nas.local.secret.previous.until",
                    java.time.Instant.now().minusSeconds(1).toString());
            radius.reload(Config.of(ended));
            assertThat(exchange(AuthAgentTest.accessRequest(4, "nemo", "arctangent", old), port))
                    .as("the overlap is over: the old secret is refused")
                    .isNull();
            byte[] after = AuthAgentTest.accessRequest(5, "nemo", "arctangent", fresh);
            AuthAgentTest.assertSignedReplyTo(exchange(after, port).packet(), after, RadiusCode.ACCESS_ACCEPT, fresh);
        }
    }

    /**
     * V5a: a reload moves a virtual server's port (the old one drains until closed), adds one (its port opens, with
     * stores of its own if it has them) and removes one (its port closes), all without a restart.
     */
    @Test
    void aReloadMovesAddsAndRemovesVirtualServersWithoutARestart() throws Exception {
        Path staff = Files.writeString(dir.resolve("staff"), "nemo    Cleartext-Password := \"arctangent\"\n");
        Path guests = Files.writeString(dir.resolve("guests"), "guest-1 Cleartext-Password := \"lounge-pass\"\n");
        String secret = new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII);
        Map<String, String> settings = new HashMap<>(Map.of(
                "auth.stores", "staff",
                "auth.store.staff.type", "file",
                "auth.store.staff.path", staff.toString(),
                "auth.plugins.dir", dir.resolve("no-plugins").toString(),
                "auth.reject.delay", "0s",
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.auth.port", "0",
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", secret));
        settings.putAll(Map.of(
                "nas.hotel.address", "127.0.0.1",
                "nas.hotel.secret", secret,
                "nas.hotel.virtual-server", "harbour"));
        Config config = Config.of(settings);
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        ServerConfig server =
                UdpAgentTest.config(Duration.ZERO, 1024, dir.resolve("aeron").toString());
        try (RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(config, auth))
                .virtualServers(VirtualServers.from(config, server.listenHost(), server.listenPort(), 0))
                .virtualServerHandlers((dictionary, v) -> VirtualServerAuth.own(config, v.name())
                        ? RadiusServer.storeHandler(VirtualServerAuth.of(config, v.name()), auth)
                                .apply(dictionary)
                        : null)
                .start()) {
            int before = radius.authPort("harbour");
            assertThat(decide(before, "nemo", "arctangent")).isEqualTo(RadiusCode.ACCESS_ACCEPT);

            // 1. harbour moves to another port: the new one answers, the old one drains
            int after = io.radiusward.testing.Ports.freePort();
            settings.put("virtual-server.harbour.auth.port", Integer.toString(after));
            radius.reload(Config.of(settings));
            Await.until(Duration.ofSeconds(5), "harbour on its new port", () -> radius.authPort("harbour") == after);
            assertThat(decide(after, "nemo", "arctangent")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(decide(before, "nemo", "arctangent"))
                    .as("draining: still answers")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(radius.stateJson()).contains("\"draining\":\"" + before + "\"");

            // 2. closed through the API: the old port goes quiet
            com.sun.net.httpserver.HttpServer http =
                    com.sun.net.httpserver.HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            http.createContext("/virtual-servers", new VirtualServersApi(TOKEN, radius));
            http.start();
            try (HttpClient client = HttpClient.newHttpClient()) {
                String base = "http://127.0.0.1:" + http.getAddress().getPort() + "/virtual-servers";
                HttpResponse<String> listed = get(client, base, TOKEN);
                assertThat(listed.body())
                        .contains("\"port\":" + before + ",\"state\":\"draining\",\"requests\":")
                        .contains("\"port\":" + after + ",\"state\":\"listening\"");
                assertThat(post(client, base + "/nowhere/ports/" + before + "/close", TOKEN)
                                .statusCode())
                        .isEqualTo(404);
                assertThat(post(client, base + "/harbour/ports/" + before + "/close", null)
                                .statusCode())
                        .isEqualTo(401);
                HttpResponse<String> current = post(client, base + "/harbour/ports/" + after + "/close", TOKEN);
                assertThat(current.statusCode())
                        .as("the port it listens on now")
                        .isEqualTo(409);
                assertThat(current.body()).contains("listens on port " + after + " now");
                assertThat(post(client, base + "/harbour/ports/1/close", TOKEN).statusCode())
                        .as("not a port of harbour's")
                        .isEqualTo(404);
                assertThat(post(client, base + "/default/ports/" + after + "/close", TOKEN)
                                .statusCode())
                        .as("default's change with a restart")
                        .isEqualTo(409);
                HttpResponse<String> closed = post(client, base + "/harbour/ports/" + before + "/close", TOKEN);
                assertThat(closed.statusCode()).isEqualTo(202);
                assertThat(closed.body()).contains("\"closing\":" + before);
            } finally {
                http.stop(0);
            }
            Await.until(
                    Duration.ofSeconds(5),
                    "the old port closed",
                    () -> radius.ports("auth").stream().noneMatch(p -> p.port() == before));
            assertThat(exchange(AuthAgentTest.accessRequest(9, "nemo", "arctangent", AuthAgentTest.SECRET), before))
                    .isNull();

            // 3. marina is added: its port opens
            settings.putAll(Map.of(
                    "virtual-server.marina.accounting.port", "0",
                    "virtual-server.marina.auth.port", "0",
                    "nas.pier.address", "127.0.0.1",
                    "nas.pier.secret", secret,
                    "nas.pier.virtual-server", "marina"));
            radius.reload(Config.of(settings));
            Await.until(Duration.ofSeconds(5), "marina listening", () -> radius.authPort("marina") > 0);
            int marina = radius.authPort("marina");
            assertThat(decide(marina, "nemo", "arctangent")).isEqualTo(RadiusCode.ACCESS_ACCEPT);

            // 3b. marina gets stores of its own on a reload (V5f): it decides with them only, at once
            int marinaIndex = radius.virtualServers().named("marina").index();
            settings.putAll(Map.of(
                    "virtual-server.marina.auth.stores", "guests",
                    "virtual-server.marina.auth.store.guests.type", "file",
                    "virtual-server.marina.auth.store.guests.path", guests.toString()));
            radius.reload(Config.of(settings));
            assertThat(radius.authentication(marinaIndex).own()).isTrue();
            assertThat(decide(marina, "guest-1", "lounge-pass")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(decide(marina, "nemo", "arctangent"))
                    .as("default's users no longer log in on it")
                    .isEqualTo(RadiusCode.ACCESS_REJECT);

            // 3c. and gives them up again: default's stores decide, its own are retired
            settings.keySet().removeIf(k -> k.startsWith("virtual-server.marina.auth.store"));
            radius.reload(Config.of(settings));
            assertThat(radius.authentication(marinaIndex).own()).isFalse();
            assertThat(decide(marina, "nemo", "arctangent")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(decide(marina, "guest-1", "lounge-pass")).isEqualTo(RadiusCode.ACCESS_REJECT);

            // 4. lounge is added with stores of its own: it decides with them only
            settings.putAll(Map.of(
                    "virtual-server.lounge.accounting.port", "0",
                    "virtual-server.lounge.auth.port", "0",
                    "virtual-server.lounge.auth.stores", "guests",
                    "virtual-server.lounge.auth.store.guests.type", "file",
                    "virtual-server.lounge.auth.store.guests.path", guests.toString(),
                    "nas.desk.address", "127.0.0.1",
                    "nas.desk.secret", secret,
                    "nas.desk.virtual-server", "lounge"));
            radius.reload(Config.of(settings));
            Await.until(Duration.ofSeconds(5), "lounge listening", () -> radius.authPort("lounge") > 0);
            int lounge = radius.authPort("lounge");
            assertThat(decide(lounge, "guest-1", "lounge-pass")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(decide(lounge, "nemo", "arctangent"))
                    .as("its own store only")
                    .isEqualTo(RadiusCode.ACCESS_REJECT);
            assertThat(radius.authentication(
                                    radius.virtualServers().named("lounge").index())
                            .own())
                    .isTrue();

            // 5. marina is removed: its port closes
            settings.keySet().removeIf(k -> k.startsWith("virtual-server.marina.") || k.startsWith("nas.pier."));
            radius.reload(Config.of(settings));
            Await.until(
                    Duration.ofSeconds(5),
                    "marina's port closed",
                    () -> radius.ports("auth").stream().noneMatch(p -> p.port() == marina));
            assertThat(exchange(AuthAgentTest.accessRequest(10, "nemo", "arctangent", AuthAgentTest.SECRET), marina))
                    .isNull();
            assertThat(radius.virtualServers().named("marina")).isNull();
            assertThat(radius.virtualServers().named("lounge").index())
                    .as("indexes stay")
                    .isEqualTo(3);

            // V5e: with server.exposed.ports, a listening port the Service leaves out is named
            assertThat(radius.stateJson()).doesNotContain("notExposed");
            int loungeAccounting = radius.accountingPort("lounge");
            settings.put("server.exposed.ports", lounge + "/udp");
            radius.reload(Config.of(settings));
            assertThat(radius.notExposed(radius.virtualServers().named("lounge")))
                    .containsExactly(loungeAccounting + "/udp");
            assertThat(radius.stateJson()).contains("\"notExposed\":\"" + loungeAccounting + "/udp\"");
            settings.remove("server.exposed.ports");
            radius.reload(Config.of(settings));
            assertThat(radius.notExposed(radius.virtualServers().named("lounge")))
                    .isEmpty();

            // 6. a new virtual server with proxy settings of its own comes with a reload (ADR 0078)
            Map<String, String> proxied = new HashMap<>(settings);
            proxied.putAll(Map.of(
                    "virtual-server.pier2.accounting.port", "0",
                    "virtual-server.pier2.auth.port", "0",
                    "virtual-server.pier2.proxy.enabled", "false"));
            radius.reload(Config.of(proxied));
            VirtualServers.VirtualServer pier2 = radius.virtualServers().named("pier2");
            assertThat(pier2).as("reloaded").isNotNull();
            Await.until(
                    Duration.ofSeconds(5),
                    "pier2's proxy taken",
                    () -> radius.authAgent().proxy(pier2.index()) == null);
        }
    }

    /** The virtual servers at start; a fault of ours at every later read, for the 500 the API answers then. */
    private static java.util.function.Supplier<VirtualServers> faultAfterStart(VirtualServers servers) {
        java.util.concurrent.atomic.AtomicBoolean started = new java.util.concurrent.atomic.AtomicBoolean();
        return () -> {
            if (started.getAndSet(true)) {
                throw new IllegalStateException("a fault of ours");
            }
            return servers;
        };
    }
}

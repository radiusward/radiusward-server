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
import io.radiusward.testing.Postgres;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * NAS entries in the configuration database (ADR 0075) end to end: written through {@code /nas-clients} into
 * PostgreSQL, their secrets sealed there, applied by a running RADIUS server — a login on a virtual server's port
 * signed with an entry's generated secret is answered — listed with the file's, and refused where a start would refuse
 * them.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
class NasClientsIT {

    private static final String TOKEN = "a-config-token-of-16";
    private static final String MARINA_TOKEN = "marina-own-token-16";

    @TempDir
    Path dir;

    private static Postgres postgres;

    @BeforeAll
    static void database() {
        postgres = Postgres.start();
    }

    @AfterEach
    void emptied() throws Exception {
        try (Connection c = postgres.connect();
                java.sql.Statement st = c.createStatement()) {
            st.execute("DROP SCHEMA IF EXISTS radiusward_config CASCADE");
        }
    }

    @AfterAll
    static void stop() {
        if (postgres != null) {
            postgres.close();
        }
    }

    @Test
    void entriesAreWrittenSealedAppliedListedAndRefusedAsAStartWould() throws Exception {
        Path users = Files.writeString(dir.resolve("users"), "nemo    Cleartext-Password := \"arctangent\"\n");
        Path key = Files.writeString(
                dir.resolve("key"), java.util.Base64.getEncoder().encodeToString(new byte[32]));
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
                Map.entry("nas.local.secret", new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII)),
                Map.entry("virtual-server.marina.accounting.port", "0"),
                Map.entry("virtual-server.marina.auth.port", "0"),
                Map.entry("virtual-server.marina.api.token", MARINA_TOKEN),
                Map.entry("nas.marina-ap.address", "127.0.0.1"),
                Map.entry("nas.marina-ap.secret", "marina-secret"),
                Map.entry("nas.marina-ap.virtual-server", "marina"),
                Map.entry("config.sql.url", postgres.url()),
                Map.entry("config.sql.user", postgres.user()),
                Map.entry("config.sql.password", postgres.password()),
                Map.entry("config.sql.poll", "200ms"),
                Map.entry("config.secrets.key-file", key.toString())));
        Config file = Config.of(settings);
        try (ConfigDatabase db = ConfigDatabase.from(file)) {
            Config start = db.atStart(file, Duration.ofSeconds(10), ServerMain::check);
            try (RadiusServer radius = RadiusServer.fromConfig(start, NasRegistry.from(start), AuthPlugins.NONE)) {
                radius.configDatabase(db);
                db.reloadCheck(radius::checkReload);
                db.activity(
                        radius.virtualServerStats().nas(),
                        i -> radius.virtualServers().byIndex(i) == null
                                ? null
                                : radius.virtualServers().byIndex(i).name(),
                        Duration.ofMillis(200));
                db.start(radius::reload, 1, radius::portRows);
                ApiTokens tokens = ApiTokens.of("config.api.token", TOKEN, radius.virtualServers());
                com.sun.net.httpserver.HttpServer http =
                        com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
                http.createContext("/virtual-servers", new VirtualServersApi(tokens, radius));
                http.createContext("/nas-clients", new NasClientsApi(tokens, radius));
                http.start();
                try (HttpClient client = HttpClient.newHttpClient()) {
                    String root = "http://127.0.0.1:" + http.getAddress().getPort();
                    String nas = root + "/nas-clients";

                    var vs = send(
                            client,
                            TOKEN,
                            "POST",
                            root + "/virtual-servers",
                            "{\"name\": \"harbour\", \"settings\": {\"accounting.port\": 0, \"auth.port\": 0}}",
                            null);
                    assertThat(vs.statusCode()).as(vs.body()).isEqualTo(201);
                    int harbour = radius.authPort("harbour");
                    assertThat(decide(harbour, "anything".getBytes(StandardCharsets.US_ASCII)))
                            .as("no NAS entry of harbour yet: silence")
                            .isEqualTo(-1);

                    var created = send(
                            client,
                            TOKEN,
                            "POST",
                            nas,
                            "{\"name\": \"harbour-sw\", \"settings\": {\"address\": \"127.0.0.1\","
                                    + " \"virtual-server\": \"harbour\"}, \"generate\": \"secret\"}",
                            null);
                    assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
                    assertThat(created.headers().firstValue("Cache-Control")).hasValue("no-store");
                    String secret = field(created.body(), "secret");
                    assertThat(secret).hasSize(32);
                    assertThat(decide(harbour, secret.getBytes(StandardCharsets.US_ASCII)))
                            .as("applied at once: a login signed with the generated secret")
                            .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                    assertThat(decide(harbour, "marina-secret".getBytes(StandardCharsets.US_ASCII)))
                            .as("marina's entry, same address, is not harbour's")
                            .isEqualTo(-1);
                    try (Connection c = postgres.connect();
                            var rs = c.createStatement()
                                    .executeQuery("SELECT key, secret FROM radiusward_config.nas_client_secret")) {
                        assertThat(rs.next()).isTrue();
                        assertThat(rs.getString(1)).isEqualTo("secret");
                        assertThat(new String(rs.getBytes(2), StandardCharsets.ISO_8859_1))
                                .as("sealed")
                                .doesNotContain(secret);
                    }

                    var list = get(client, TOKEN, nas);
                    assertThat(list.statusCode()).isEqualTo(200);
                    assertThat(list.body())
                            .contains("\"name\":\"local\",\"source\":\"file\",\"virtualServer\":\"default\"")
                            .contains("\"name\":\"harbour-sw\",\"source\":\"database\",\"virtualServer\":\"harbour\"")
                            .contains("\"secrets\":[\"secret\"]")
                            .doesNotContain(secret)
                            .doesNotContain("marina-secret")
                            .doesNotContain("\"dynamic\"");
                    assertThat(get(client, TOKEN, nas + "?virtual-server=harbour")
                                    .body())
                            .contains("harbour-sw")
                            .doesNotContain("\"local\"");
                    var one = get(client, TOKEN, nas + "/harbour-sw");
                    String version = one.headers().firstValue("ETag").orElseThrow();
                    assertThat(one.body()).contains("\"address\":\"127.0.0.1\"").contains("\"applied\":true");
                    assertThat(one.body())
                            .as("what it sent and was answered, since start (ADR 0075)")
                            .contains("\"activity\":{\"access\":")
                            .contains("\"accepted\":1,")
                            .contains("\"lastFrom\":\"127.0.0.1\"")
                            .contains("\"lastSeen\":\"");
                    var unknown = get(client, TOKEN, nas + "/_unknown");
                    assertThat(unknown.statusCode()).isEqualTo(200);
                    assertThat(unknown.body())
                            .as("the login before harbour had an entry: refused, kept with what it was")
                            .contains("{\"address\":\"127.0.0.1\",\"virtualServer\":\"harbour\","
                                    + "\"kind\":\"Access-Request\",\"requests\":1,")
                            .contains("\"unknownIpv6\":0");
                    assertThat(get(client, MARINA_TOKEN, nas + "/_unknown").body())
                            .as("another virtual server's unknown senders are not marina's to see")
                            .doesNotContain("harbour");

                    // kept in the configuration database: written by this server, added up with another's, and read
                    // back by a server that starts again
                    io.radiusward.testing.Await.until(Duration.ofSeconds(10), "harbour-sw's activity written", () -> {
                        try (Connection c = postgres.connect();
                                var rs = c.createStatement()
                                        .executeQuery("SELECT accepted FROM radiusward_config.nas_client_activity"
                                                + " WHERE server_id = 1 AND name = 'harbour-sw'")) {
                            return rs.next() && rs.getLong(1) == 1;
                        } catch (java.sql.SQLException ex) {
                            return false;
                        }
                    });
                    try (Connection c = postgres.connect()) {
                        c.createStatement()
                                .executeUpdate("INSERT INTO radiusward_config.nas_client_activity (server_id, name,"
                                        + " access, accounting, accepted, rejected, last_seen, last_from) VALUES"
                                        + " (2, 'harbour-sw', 5, 7, 4, 1, now() + interval '1 minute', '10.9.9.9')");
                        c.createStatement()
                                .executeUpdate("INSERT INTO radiusward_config.nas_unknown_sender (server_id, address,"
                                        + " virtual_server, kind, requests, last_seen, nas_identifier) VALUES"
                                        + " (2, '198.51.100.77', 'harbour', 'Accounting-Request', 3, now(), 'sw-77')");
                    }
                    assertThat(get(client, TOKEN, nas + "/harbour-sw").body())
                            .as("server 2's counts added to this one's; its later request is the last one")
                            .contains("\"accounting\":7,")
                            .contains("\"accepted\":5,")
                            .contains("\"rejected\":1")
                            .contains("\"lastFrom\":\"10.9.9.9\"");
                    assertThat(get(client, TOKEN, nas + "/_unknown").body())
                            .as("server 2's unknown sender listed too")
                            .contains("\"address\":\"198.51.100.77\",\"virtualServer\":\"harbour\"")
                            .contains("\"nasIdentifier\":\"sw-77\"");
                    NasActivity restarted = new NasActivity();
                    restarted.restore(
                            db.activityRows().stream()
                                    .filter(r -> r.serverId() == 1)
                                    .toList(),
                            java.util.List.of());
                    assertThat(restarted.of("harbour-sw").accepted())
                            .as("a server that starts again goes on from what it wrote")
                            .isEqualTo(1);

                    var marina = get(client, MARINA_TOKEN, nas);
                    assertThat(marina.body())
                            .as("its own entries only")
                            .contains("marina-ap")
                            .doesNotContain("harbour-sw");
                    assertThat(get(client, MARINA_TOKEN, nas + "/harbour-sw").statusCode())
                            .isEqualTo(404);
                    assertThat(send(client, MARINA_TOKEN, "POST", nas, "{\"name\": \"x\"}", null)
                                    .statusCode())
                            .isEqualTo(403);

                    var bad = send(
                            client,
                            TOKEN,
                            "POST",
                            nas,
                            "{\"name\": \"sw-2\", \"settings\": {\"address\": \"nope\"}, \"secrets\": {\"secret\": \"s\"}}",
                            null);
                    assertThat(bad.statusCode()).isEqualTo(422);
                    assertThat(bad.body()).contains("\"field\":\"address\"");
                    assertThat(send(
                                            client,
                                            TOKEN,
                                            "POST",
                                            nas,
                                            "{\"name\": \"local\", \"settings\": {\"address\": \"10.0.0.1\"}}",
                                            null)
                                    .statusCode())
                            .as("the file's name")
                            .isEqualTo(409);
                    assertThat(send(client, TOKEN, "PUT", nas + "/harbour-sw", "{\"settings\": {}}", null)
                                    .statusCode())
                            .isEqualTo(428);

                    var moved = send(
                            client,
                            TOKEN,
                            "PUT",
                            nas + "/harbour-sw",
                            "{\"settings\": {\"address\": \"127.0.0.2\", \"virtual-server\": \"harbour\"}}",
                            version);
                    assertThat(moved.statusCode()).as(moved.body()).isEqualTo(200);
                    assertThat(moved.body()).doesNotContain(secret);
                    assertThat(decide(harbour, secret.getBytes(StandardCharsets.US_ASCII)))
                            .as("127.0.0.1 is no NAS entry of harbour any more")
                            .isEqualTo(-1);
                    assertThat(send(
                                            client,
                                            TOKEN,
                                            "PUT",
                                            nas + "/harbour-sw",
                                            "{\"settings\": {\"address\": \"127.0.0.1\"}}",
                                            version)
                                    .statusCode())
                            .as("read at the old version")
                            .isEqualTo(412);

                    String now = get(client, TOKEN, nas + "/harbour-sw")
                            .headers()
                            .firstValue("ETag")
                            .orElseThrow();
                    var vsVersion = get(client, TOKEN, root + "/virtual-servers/harbour")
                            .headers()
                            .firstValue("ETag")
                            .orElseThrow();
                    var inUse = send(client, TOKEN, "DELETE", root + "/virtual-servers/harbour", null, vsVersion);
                    assertThat(inUse.statusCode())
                            .as("harbour-sw still names it")
                            .isEqualTo(409);
                    assertThat(send(client, TOKEN, "DELETE", nas + "/harbour-sw", null, now)
                                    .statusCode())
                            .isEqualTo(204);
                    assertThat(get(client, TOKEN, nas + "/harbour-sw").statusCode())
                            .isEqualTo(404);
                    try (Connection c = postgres.connect();
                            var rs = c.createStatement()
                                    .executeQuery("SELECT count(*) FROM radiusward_config.nas_client_secret")) {
                        rs.next();
                        assertThat(rs.getInt(1)).as("its secrets went with it").isZero();
                    }
                    assertThat(send(client, TOKEN, "DELETE", root + "/virtual-servers/harbour", null, vsVersion)
                                    .statusCode())
                            .isEqualTo(204);
                } finally {
                    http.stop(0);
                }
            }
        }
    }

    private static HttpResponse<String> get(HttpClient client, String token, String url) throws Exception {
        return send(client, token, "GET", url, null, null);
    }

    private static HttpResponse<String> send(
            HttpClient client, String token, String method, String url, String body, String ifMatch) throws Exception {
        java.net.http.HttpRequest.Builder b = java.net.http.HttpRequest.newBuilder(java.net.URI.create(url))
                .header("Authorization", "Bearer " + token)
                .method(
                        method,
                        body == null
                                ? java.net.http.HttpRequest.BodyPublishers.noBody()
                                : java.net.http.HttpRequest.BodyPublishers.ofString(body));
        if (ifMatch != null) {
            b.header("If-Match", ifMatch);
        }
        return client.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String field(String json, String name) {
        java.util.regex.Matcher m =
                java.util.regex.Pattern.compile("\"" + name + "\":\"([^\"]*)\"").matcher(json);
        assertThat(m.find()).as(name + " in " + json).isTrue();
        return m.group(1);
    }

    /** The code of the answer to one Access-Request for nemo signed with {@code secret}; -1 for none. */
    private static int decide(int port, byte[] secret) {
        return Logins.pap(port, secret);
    }
}

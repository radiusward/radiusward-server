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
import io.radiusward.testing.Await;
import io.radiusward.testing.Postgres;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * ADR 0074, V6a against a real PostgreSQL: a virtual server defined in the configuration database starts with the
 * RADIUS server, answers the file's NAS entry that names it, moves its port when its row changes, keeps its last good
 * version when a row does not validate, and goes when its row is deleted. Skipped where Docker is missing, a failure
 * where it is required.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
class ConfigDatabaseIT {

    private static final byte[] HOTEL = "hotel-secret".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path dir;

    /** One PostgreSQL for the class; each test starts from an empty configuration schema. */
    private static Postgres postgres;

    @BeforeAll
    static void database() {
        postgres = Postgres.start();
    }

    @AfterEach
    void emptied() throws Exception {
        try (Connection c = connect();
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

    private static Connection connect() throws Exception {
        return postgres.connect();
    }

    /** Inserts or replaces row {@code name} with {@code settings} (a JSON object), with a new version. */
    private void put(String name, String settings) throws Exception {
        try (Connection c = connect();
                PreparedStatement st = c.prepareStatement("INSERT INTO radiusward_config.virtual_server (name,"
                        + " settings, changed_by) VALUES (?, ?::jsonb, 'test') ON CONFLICT (name) DO UPDATE SET"
                        + " settings = EXCLUDED.settings, version = nextval('radiusward_config.virtual_server_version'),"
                        + " changed_at = now()")) {
            st.setString(1, name);
            st.setString(2, settings);
            st.executeUpdate();
        }
    }

    private void delete(String name) throws Exception {
        try (Connection c = connect();
                PreparedStatement st =
                        c.prepareStatement("DELETE FROM radiusward_config.virtual_server WHERE name = ?")) {
            st.setString(1, name);
            st.executeUpdate();
        }
    }

    @Test
    void aVirtualServerFromTheDatabaseStartsMovesStaysWhenBrokenAndGoes() throws Exception {

        Path users = Files.writeString(dir.resolve("users"), "nemo    Cleartext-Password := \"arctangent\"\n");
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
                Map.entry("nas.hotel.address", "127.0.0.1"),
                Map.entry("nas.hotel.secret", "hotel-secret"),
                Map.entry("nas.hotel.virtual-server", "harbour"), // defined in the database
                Map.entry("config.sql.url", postgres.url()),
                Map.entry("config.sql.user", postgres.user()),
                Map.entry("config.sql.password", postgres.password()),
                Map.entry("config.sql.poll", "200ms")));
        Config file = Config.of(settings);

        // the schema and its table are created on the first read; harbour's row before the start
        try (ConfigSource first = jdbc(file)) {
            assertThat(first.read()).isEmpty();
        }
        put("harbour", "{\"accounting.port\": 0, \"auth.port\": 0}");

        try (ConfigDatabase db = ConfigDatabase.from(file)) {
            Config start = db.atStart(file, Duration.ofSeconds(10), ServerMain::check);
            try (RadiusServer radius = RadiusServer.fromConfig(start, NasRegistry.from(start), AuthPlugins.NONE)) {
                radius.configDatabase(db);
                db.start(radius::reload);

                int harbour = radius.authPort("harbour");
                assertThat(harbour).isPositive().isNotEqualTo(radius.authPort());
                assertThat(decide(harbour, HOTEL))
                        .as("the file's hotel entry, on harbour's port")
                        .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                assertThat(radius.stateJson())
                        .contains("\"harbour\":{\"source\":\"database\"")
                        .contains("\"configDatabase\":{\"rows\":1,\"applied\":1");
                assertThat(radius.ofTheFile("harbour"))
                        .as("the database's: no token of a file virtual server of that name reaches it")
                        .isFalse();

                // 1. its row moves its port: the new one answers (the old one drains, V5a)
                int moved = io.radiusward.testing.Ports.freePort();
                put("harbour", "{\"accounting.port\": 0, \"auth.port\": " + moved + "}");
                Await.until(
                        Duration.ofSeconds(10), "harbour on its new port", () -> radius.authPort("harbour") == moved);
                assertThat(decide(moved, HOTEL)).isEqualTo(RadiusCode.ACCESS_ACCEPT);

                // 2. a row that does not validate: refused, harbour stays as it was
                put("harbour", "{\"accounting.port\": \"not-a-port\", \"auth.port\": 0}");
                Await.until(
                        Duration.ofSeconds(10),
                        "the bad row refused",
                        () -> radius.stateJson()
                                .contains("\"refused\":{\"harbour\":\"virtual-server.harbour.accounting.port"));
                assertThat(radius.authPort("harbour")).isEqualTo(moved);
                assertThat(decide(moved, HOTEL)).isEqualTo(RadiusCode.ACCESS_ACCEPT);

                // 3. a second virtual server appears; a nested value is refused
                put("lounge", "{\"accounting.port\": 0, \"auth.port\": 0}");
                put("pier", "{\"accounting.port\": {\"port\": 1}}");
                Await.until( // added by the reload, its sockets opened when the agents next receive (V5a)
                        Duration.ofSeconds(10),
                        "lounge listening",
                        () -> radius.virtualServers().named("lounge") != null && radius.authPort("lounge") > 0);
                Await.until(
                        Duration.ofSeconds(10),
                        "pier refused",
                        () -> radius.stateJson()
                                .contains(
                                        "\"pier\":\"virtual-server.pier.accounting.port: a string, number or boolean"));

                // 4. its row deleted: lounge goes
                int lounge = radius.authPort("lounge");
                delete("lounge");
                Await.until(
                        Duration.ofSeconds(10),
                        "lounge gone",
                        () -> radius.virtualServers().named("lounge") == null);
                Await.until(
                        Duration.ofSeconds(5),
                        "lounge's port closed",
                        () -> radius.ports("auth").stream().noneMatch(p -> p.port() == lounge));
            }
        }
    }

    private static final String TOKEN = "a-config-token-of-16";

    /** V6b–V6d through the API: a catch-all's sealed secret, versions, rotation, port state, deletion. */
    @Test
    void theApiWritesVirtualServersWithSealedCatchAllSecrets() throws Exception {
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
                db.start(radius::reload, 1, radius::portRows);
                com.sun.net.httpserver.HttpServer http =
                        com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
                http.createContext("/virtual-servers", new VirtualServersApi(TOKEN, radius));
                http.start();
                try (java.net.http.HttpClient client = java.net.http.HttpClient.newHttpClient()) {
                    String base = "http://127.0.0.1:" + http.getAddress().getPort() + "/virtual-servers";

                    assertThat(send(client, "POST", base, "{\"name\": \"x\",", null)
                                    .statusCode())
                            .as("malformed JSON")
                            .isEqualTo(400);
                    assertThat(send(client, "POST", base, "{\"name\": \"" + "x".repeat(70_000) + "\"}", null)
                                    .statusCode())
                            .as("over 64 KiB")
                            .isEqualTo(413);

                    // V6b/V6c: created with a catch-all; its secret is returned once and stored sealed
                    var created = send(
                            client,
                            "POST",
                            base,
                            "{\"name\": \"harbour\", \"settings\":"
                                    + " {\"accounting.port\": 0, \"auth.port\": 0, \"catch-all.address\": \"127.0.0.1/32\"}}",
                            null);
                    assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
                    assertThat(created.body()).as("its ports bound").doesNotContain("failedPorts");
                    String secret = field(created.body(), "secret");
                    assertThat(secret).hasSize(32);
                    try (Connection c = connect();
                            var rs = c.createStatement()
                                    .executeQuery("SELECT secret FROM radiusward_config.virtual_server_secret")) {
                        assertThat(rs.next()).isTrue();
                        assertThat(new String(rs.getBytes(1), StandardCharsets.ISO_8859_1))
                                .doesNotContain(secret);
                    }
                    Await.until( // created by the API, its sockets opened when the agents next receive (V5a)
                            Duration.ofSeconds(10), "harbour listening", () -> radius.authPort("harbour") > 0);
                    int harbour = radius.authPort("harbour");
                    byte[] first = secret.getBytes(StandardCharsets.US_ASCII);
                    assertThat(decide(harbour, first))
                            .as("the catch-all, with the returned secret")
                            .isEqualTo(RadiusCode.ACCESS_ACCEPT);

                    // V6d: this server's ports in server_port_state, returned with the virtual server
                    Await.until(
                            Duration.ofSeconds(10),
                            "port state written",
                            () -> quietly(client, base + "/harbour").contains("\"servers\":[{\"server\":1"));
                    var read = get(client, base + "/harbour");
                    assertThat(read.body())
                            .contains("\"source\":\"database\"")
                            .contains("\"settings\":{")
                            .contains("\"catchAll\":{\"entry\":\"harbour-catch-all\"")
                            .contains("\"transport\":\"auth\",\"address\":\"127.0.0.1\",\"port\":" + harbour)
                            .contains("\"stale\":false")
                            .doesNotContain(secret);
                    String version =
                            read.headers().firstValue("ETag").orElseThrow().replace("\"", "");

                    // V6c: If-Match
                    var ownAuth = send(
                            client,
                            "PUT",
                            base + "/harbour",
                            "{\"settings\": {\"accounting.port\": 0, \"auth.port\": 0, \"catch-all.address\":"
                                    + " \"127.0.0.1/32\", \"auth.reject.delay\": \"0s\", \"auth.stores\": \"own\","
                                    + " \"auth.store.own.type\": \"file\", \"auth.store.own.path\": \"" + users
                                    + "\"}}",
                            version);
                    assertThat(ownAuth.statusCode())
                            .as("authentication settings of its own, without a restart (V5f): " + ownAuth.body())
                            .isEqualTo(200);
                    version = ownAuth.headers().firstValue("ETag").orElseThrow().replace("\"", "");
                    var badPool = send(
                            client,
                            "PUT",
                            base + "/harbour",
                            "{\"settings\": {\"accounting.port\": 0, \"auth.port\": 0, \"catch-all.address\":"
                                    + " \"127.0.0.1/32\", \"auth.reject.delay\": \"0s\", \"auth.stores\": \"own\","
                                    + " \"auth.store.own.type\": \"file\", \"auth.store.own.path\": \"" + users
                                    + "\", \"auth.pools\": \"vpn\", \"auth.pool.vpn.range\": \"10.0.9.300\"}}",
                            version);
                    assertThat(badPool.statusCode())
                            .as("a pool no reload would apply is refused, not stored (ADR 0079): " + badPool.body())
                            .isEqualTo(422);
                    assertThat(badPool.body()).contains("auth.pool.vpn.range").contains("10.0.9.300");
                    var badLease = send(
                            client,
                            "PUT",
                            base + "/harbour",
                            "{\"settings\": {\"accounting.port\": 0, \"auth.port\": 0, \"catch-all.address\":"
                                    + " \"127.0.0.1/32\", \"auth.reject.delay\": \"0s\", \"auth.stores\": \"own\","
                                    + " \"auth.store.own.type\": \"file\", \"auth.store.own.path\": \"" + users
                                    + "\", \"auth.pools\": \"vpn\", \"auth.pool.vpn.range\": \"10.0.9.10-10.0.9.20\","
                                    + " \"auth.pool.vpn.lease\": \"abc\"}}",
                            version);
                    assertThat(badLease.statusCode()).as(badLease.body()).isEqualTo(422);
                    assertThat(badLease.body()).contains("auth.pool.vpn.lease");
                    var badRealm = send(
                            client,
                            "PUT",
                            base + "/harbour",
                            "{\"settings\": {\"accounting.port\": 0, \"auth.port\": 0, \"catch-all.address\":"
                                    + " \"127.0.0.1/32\", \"auth.reject.delay\": \"0s\", \"auth.stores\": \"own\","
                                    + " \"auth.store.own.type\": \"file\", \"auth.store.own.path\": \"" + users
                                    + "\", \"proxy.enabled\": \"true\", \"realm.p.name\": \"partner.example\","
                                    + " \"realm.p.pool\": \"nowhere\"}}",
                            version);
                    assertThat(badRealm.statusCode())
                            .as("a realm naming a server group that does not exist: refused, not stored: "
                                    + badRealm.body())
                            .isEqualTo(422);
                    assertThat(badRealm.body()).contains("nowhere");
                    var badRewrite = send(
                            client,
                            "PUT",
                            base + "/harbour",
                            "{\"settings\": {\"accounting.port\": 0, \"auth.port\": 0, \"catch-all.address\":"
                                    + " \"127.0.0.1/32\", \"auth.reject.delay\": \"0s\", \"auth.stores\": \"own\","
                                    + " \"auth.store.own.type\": \"file\", \"auth.store.own.path\": \"" + users
                                    + "\", \"proxy.enabled\": \"true\", \"realm.p.name\": \"partner.example\","
                                    + " \"realm.p.pool\": \"g\", \"realm.p.post-proxy.remove\": \"No-Such-Attribute\","
                                    + " \"pool.g.servers\": \"harbour-h\", \"home.harbour-h.address\": \"127.0.0.1:18120\"},"
                                    + " \"secrets\": {\"home.harbour-h.secret\": \"home-secret-0123456789\"}}",
                            version);
                    assertThat(badRewrite.statusCode())
                            .as("a rewrite naming no attribute of the dictionary: refused, not stored (ADR 0078): "
                                    + badRewrite.body())
                            .isEqualTo(422);
                    assertThat(badRewrite.body()).contains("No-Such-Attribute");
                    String change = "{\"settings\": {\"accounting.port\": 0, \"auth.port\": 0,"
                            + " \"catch-all.address\": \"127.0.0.1/32\", \"listen.host\": \"127.0.0.1\"}}";
                    assertThat(send(client, "PUT", base + "/harbour", change, null)
                                    .statusCode())
                            .isEqualTo(428);
                    assertThat(send(client, "PUT", base + "/harbour", change, "999")
                                    .statusCode())
                            .isEqualTo(412);
                    var replaced = send(client, "PUT", base + "/harbour", change, version);
                    assertThat(replaced.statusCode()).as(replaced.body()).isEqualTo(200);
                    assertThat(replaced.body())
                            .as("the catch-all keeps its secret")
                            .doesNotContain("secret")
                            .contains("\"applied\":true");
                    var invalid = send(
                            client,
                            "PUT",
                            base + "/harbour",
                            "{\"settings\": {\"accounting.port\": \"x\"}}",
                            replaced.headers().firstValue("ETag").orElseThrow());
                    assertThat(invalid.statusCode()).isEqualTo(422);
                    assertThat(invalid.body()).contains("{\"field\":\"accounting.port\",\"message\":");

                    // V6b: rotation, both secrets accepted until the overlap ends
                    var rotated = send(client, "POST", base + "/harbour/secret/rotate", "{\"overlap\": \"1h\"}", null);
                    assertThat(rotated.statusCode()).as(rotated.body()).isEqualTo(200);
                    byte[] second = field(rotated.body(), "secret").getBytes(StandardCharsets.US_ASCII);
                    assertThat(rotated.body()).contains("\"previousUntil\":");
                    assertThat(decide(harbour, second)).isEqualTo(RadiusCode.ACCESS_ACCEPT);
                    assertThat(decide(harbour, first))
                            .as("the previous one, during the overlap")
                            .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                    assertThat(send(client, "POST", base + "/harbour/secret/end-overlap", "{}", null)
                                    .statusCode())
                            .isEqualTo(200);
                    assertThat(decide(harbour, first)).as("no more").isEqualTo(-1);
                    assertThat(decide(harbour, second)).isEqualTo(RadiusCode.ACCESS_ACCEPT);

                    // a store of its own that does not open is refused before it is stored, not stored and unused
                    var missing = send(
                            client,
                            "POST",
                            base,
                            "{\"name\": \"lagoon\", \"settings\": {\"accounting.port\": 0, \"auth.port\": 0,"
                                    + " \"auth.stores\": \"guests\", \"auth.store.guests.type\": \"file\","
                                    + " \"auth.store.guests.path\": \"" + dir.resolve("no-such-file") + "\"}}",
                            null);
                    assertThat(missing.statusCode()).as(missing.body()).isEqualTo(422);
                    assertThat(missing.body()).contains("{\"field\":\"auth.store.guests.path\"");
                    assertThat(get(client, base + "/lagoon").statusCode())
                            .as("nothing stored")
                            .isEqualTo(404);
                    var lagoon = send(
                            client,
                            "POST",
                            base,
                            "{\"name\": \"lagoon\", \"settings\": {\"accounting.port\": 0, \"auth.port\": 0,"
                                    + " \"auth.stores\": \"guests\", \"auth.store.guests.type\": \"file\","
                                    + " \"auth.store.guests.path\": \"" + users + "\"}}",
                            null);
                    assertThat(lagoon.statusCode()).as(lagoon.body()).isEqualTo(201);
                    assertThat(lagoon.body()).contains("\"applied\":true");
                    assertThat(send(
                                            client,
                                            "DELETE",
                                            base + "/lagoon",
                                            null,
                                            lagoon.headers()
                                                    .firstValue("ETag")
                                                    .orElseThrow()
                                                    .replace("\"", ""))
                                    .statusCode())
                            .isEqualTo(204);

                    // V6f: a store checked with the settings as typed, before they are saved; nothing stored
                    var reached = send(
                            client,
                            "POST",
                            base + "/harbour/store-check",
                            "{\"store\": \"guests\", \"settings\": {\"type\": \"file\", \"path\": \"" + users + "\"}}",
                            null);
                    assertThat(reached.statusCode()).as(reached.body()).isEqualTo(200);
                    assertThat(reached.body()).startsWith("{\"store\":\"guests\",\"ok\":true,\"millis\":");
                    var unreadable = send(
                            client,
                            "POST",
                            base + "/harbour/store-check",
                            "{\"store\": \"guests\", \"settings\": {\"type\": \"file\", \"path\": \""
                                    + dir.resolve("no-such-file") + "\"}}",
                            null);
                    assertThat(unreadable.body()).contains("\"ok\":false,\"message\":\"path: ");
                    assertThat(send(client, "POST", base + "/nope/store-check", "{\"store\": \"x\"}", null)
                                    .statusCode())
                            .isEqualTo(404);
                    var nameless = send(client, "POST", base + "/harbour/store-check", "{\"settings\": {}}", null);
                    assertThat(nameless.statusCode()).isEqualTo(422);
                    assertThat(nameless.body()).contains("{\"field\":\"store\"");

                    // V5g: a login tested without a device: decided by its handler, nothing leased or logged
                    var accepted = send(
                            client,
                            "POST",
                            base + "/harbour/login-test",
                            "{\"user\": \"nemo\", \"password\": \"arctangent\"}",
                            null);
                    assertThat(accepted.statusCode()).as(accepted.body()).isEqualTo(200);
                    assertThat(accepted.body())
                            .contains("\"decision\":\"Access-Accept\"")
                            .contains("user found in store")
                            .doesNotContain("arctangent");
                    assertThat(send(
                                            client,
                                            "POST",
                                            base + "/harbour/login-test",
                                            "{\"user\": \"nemo\", \"password\": \"wrong\"}",
                                            null)
                                    .body())
                            .contains("\"decision\":\"Access-Reject\"");
                    var noSuchNas = send(
                            client,
                            "POST",
                            base + "/harbour/login-test",
                            "{\"user\": \"nemo\", \"password\": \"x\", \"nas\": \"nope\"}",
                            null);
                    assertThat(noSuchNas.statusCode()).isEqualTo(422);
                    assertThat(noSuchNas.body()).contains("{\"field\":\"nas\"");
                    var fromItsCatchAll = send(
                            client,
                            "POST",
                            base + "/harbour/login-test",
                            "{\"user\": \"nemo\", \"password\": \"arctangent\", \"nas\": \"harbour-catch-all\","
                                    + " \"attributes\": {\"Called-Station-Id\": \"00-11-22-33-44-55:Harbour\"}}",
                            null);
                    assertThat(fromItsCatchAll.body())
                            .as("from one of its NAS entries, with the attributes as sent")
                            .contains("\"decision\":")
                            .contains("Called-Station-Id = 00-11-22-33-44-55:Harbour");
                    var noUser = send(client, "POST", base + "/harbour/login-test", "{\"password\": \"x\"}", null);
                    assertThat(noUser.statusCode()).isEqualTo(422);
                    assertThat(noUser.body()).contains("{\"field\":\"user\"");
                    assertThat(send(client, "POST", base + "/nope/login-test", "{\"user\": \"nemo\"}", null)
                                    .statusCode())
                            .isEqualTo(404);

                    // V6e: a secret setting goes in secrets, sealed in its own table, listed by name only
                    var plain = send(
                            client,
                            "POST",
                            base,
                            "{\"name\": \"pier\", \"settings\": {\"accounting.port\": 0, \"auth.port\": 0,"
                                    + " \"auth.store.db.password\": \"hunter2\"}}",
                            null);
                    assertThat(plain.statusCode()).isEqualTo(422);
                    assertThat(plain.body()).contains("{\"field\":\"auth.store.db.password\"");
                    var pier = send(
                            client,
                            "POST",
                            base,
                            "{\"name\": \"pier\", \"settings\": {\"accounting.port\": 0, \"auth.port\": 0,"
                                    + " \"auth.stores\": \"guests\", \"auth.store.guests.type\": \"file\","
                                    + " \"auth.store.guests.path\": \"" + users + "\"},"
                                    + " \"secrets\": {\"auth.cui.key\": \"hunter2\"}}",
                            null);
                    assertThat(pier.statusCode()).as(pier.body()).isEqualTo(201);
                    var pierRead = get(client, base + "/pier");
                    assertThat(pierRead.body())
                            .contains("\"secrets\":[\"auth.cui.key\"]")
                            .doesNotContain("hunter2");
                    try (Connection c = connect();
                            PreparedStatement st = c.prepareStatement("SELECT key, secret FROM"
                                    + " radiusward_config.virtual_server_setting_secret WHERE name = 'pier'");
                            java.sql.ResultSet rs = st.executeQuery()) {
                        assertThat(rs.next()).isTrue();
                        assertThat(rs.getString(1)).isEqualTo("auth.cui.key");
                        assertThat(new String(rs.getBytes(2), StandardCharsets.ISO_8859_1))
                                .as("sealed in the database")
                                .doesNotContain("hunter2");
                    }
                    String pierVersion =
                            pierRead.headers().firstValue("ETag").orElseThrow().replace("\"", "");
                    var removed = send(
                            client,
                            "PUT",
                            base + "/pier",
                            "{\"settings\": {\"accounting.port\": 0, \"auth.port\": 0}, \"secrets\":"
                                    + " {\"auth.cui.key\": null}}",
                            pierVersion);
                    assertThat(removed.statusCode()).as(removed.body()).isEqualTo(200);
                    assertThat(get(client, base + "/pier").body()).contains("\"secrets\":[]");
                    assertThat(send(
                                            client,
                                            "DELETE",
                                            base + "/pier",
                                            null,
                                            removed.headers()
                                                    .firstValue("ETag")
                                                    .orElseThrow()
                                                    .replace("\"", ""))
                                    .statusCode())
                            .isEqualTo(204);

                    var impact = get(client, base + "/harbour/impact");
                    assertThat(impact.body())
                            .contains("\"nasEntries\":[\"harbour-catch-all\"]")
                            .contains(harbour + "/udp");

                    // V6c: deleted; the file's are not the API's
                    assertThat(send(client, "DELETE", base + "/default", null, "1")
                                    .statusCode())
                            .isEqualTo(409);
                    assertThat(send(client, "DELETE", base + "/harbour", null, null)
                                    .statusCode())
                            .as("If-Match required, as for PUT")
                            .isEqualTo(428);
                    assertThat(send(client, "DELETE", base + "/harbour", null, "999")
                                    .statusCode())
                            .isEqualTo(412);
                    String current = get(client, base + "/harbour")
                            .headers()
                            .firstValue("ETag")
                            .orElseThrow();
                    assertThat(send(client, "DELETE", base + "/harbour", null, current)
                                    .statusCode())
                            .isEqualTo(204);
                    assertThat(get(client, base + "/harbour").statusCode()).isEqualTo(404);
                    assertThat(decide(harbour, second)).isEqualTo(-1);

                    // a port no configuration knows is busy (another program has it): stored and applied, and the
                    // answer says which port did not bind and why
                    try (java.net.DatagramSocket other =
                            new java.net.DatagramSocket(new java.net.InetSocketAddress("127.0.0.1", 0))) {
                        var busy = send(
                                client,
                                "POST",
                                base,
                                "{\"name\": \"marina\", \"settings\": {\"accounting.port\": " + other.getLocalPort()
                                        + ", \"auth.port\": 0}}",
                                null);
                        assertThat(busy.statusCode()).as(busy.body()).isEqualTo(201);
                        assertThat(busy.body())
                                .contains("\"applied\":true")
                                .contains("\"failedPorts\":[{\"socket\":\"accounting\",\"transport\":\"udp\","
                                        + "\"port\":" + other.getLocalPort() + ",\"error\":\"cannot bind")
                                .doesNotContain("\"socket\":\"auth\"");
                        assertThat(radius.stateJson())
                                .as("/state says so too, with the reason")
                                .contains("\"accounting\":{\"port\":-1,\"state\":\"failed\"")
                                .contains("\"failed\":\"cannot bind");
                    }

                    // what is not a write of the API, or not one it can read, is said so and stores nothing
                    assertThat(send(client, "PATCH", base + "/harbour", "{}", "1")
                                    .statusCode())
                            .as("no such request")
                            .isEqualTo(405);
                    var notJson = send(client, "POST", base, "{\"name\": \"quay\", \"settings\": {", null);
                    assertThat(notJson.statusCode()).as(notJson.body()).isEqualTo(400);
                    assertThat(send(
                                            client,
                                            "POST",
                                            base,
                                            "{\"name\": \"quay\", \"pad\": \"" + "x".repeat(70_000) + "\"}",
                                            null)
                                    .statusCode())
                            .as("more than 64 KiB")
                            .isEqualTo(413);
                    var noName = send(client, "POST", base, "{\"settings\": {\"accounting.port\": 0}}", null);
                    assertThat(noName.statusCode()).isEqualTo(422);
                    assertThat(noName.body()).contains("\"field\":\"name\"");
                    var settingsNoObject =
                            send(client, "POST", base, "{\"name\": \"quay\", \"settings\": \"x\"}", null);
                    assertThat(settingsNoObject.statusCode()).isEqualTo(422);
                    assertThat(settingsNoObject.body()).contains("\"field\":\"settings\"");
                    var nested = send(
                            client,
                            "POST",
                            base,
                            "{\"name\": \"quay\", \"settings\": {\"accounting.port\": {\"a\": 1}}}",
                            null);
                    assertThat(nested.statusCode()).isEqualTo(422);
                    assertThat(nested.body()).contains("\"field\":\"accounting.port\"");
                    assertThat(send(client, "PUT", base + "/harbour", "{\"settings\": {}}", null)
                                    .statusCode())
                            .as("a replacement names the version it read")
                            .isEqualTo(428);
                    assertThat(send(client, "DELETE", base + "/harbour", null, "not-a-version")
                                    .statusCode())
                            .isEqualTo(428);
                    var overlap =
                            send(client, "POST", base + "/harbour/secret/rotate", "{\"overlap\": \"soon\"}", null);
                    assertThat(overlap.statusCode()).isEqualTo(422);
                    assertThat(overlap.body()).contains("\"field\":\"overlap\"");
                    assertThat(get(client, base).body())
                            .as("none of these stored anything")
                            .doesNotContain("\"name\":\"quay\"");
                } finally {
                    http.stop(0);
                }
            }
        }
    }

    /** The body of a GET, empty when it fails: for a wait that asks again. */
    private static String quietly(java.net.http.HttpClient client, String url) {
        try {
            return get(client, url).body();
        } catch (Exception e) {
            return "";
        }
    }

    /**
     * Two servers, each with its own connection, rotate one secret: the second finds the first's overlap in the
     * statement that would replace it, so the row never loses the secret devices still use.
     */
    @Test
    void aStoredVirtualServersApiTokenIsRotatedWithAnOverlap() throws Exception { // ADR 0074, V4c amended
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
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII)),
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
                db.start(radius::reload, 1, radius::portRows);
                com.sun.net.httpserver.HttpServer http =
                        com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
                http.createContext(
                        "/virtual-servers",
                        new VirtualServersApi(ApiTokens.of("config.api.token", TOKEN, radius::virtualServers), radius));
                http.start();
                try (java.net.http.HttpClient client = java.net.http.HttpClient.newHttpClient()) {
                    String base = "http://127.0.0.1:" + http.getAddress().getPort() + "/virtual-servers";
                    var created = send(
                            client,
                            "POST",
                            base,
                            "{\"name\": \"pier\", \"settings\": {\"accounting.port\": 0, \"auth.port\": 0}}",
                            null);
                    assertThat(created.statusCode()).as(created.body()).isEqualTo(201);

                    var first = send(client, "POST", base + "/pier/api-token/rotate", "{\"overlap\": \"1h\"}", null);
                    assertThat(first.statusCode()).as(first.body()).isEqualTo(200);
                    assertThat(first.body())
                            .as("none before: nothing to overlap")
                            .contains("\"previousUntil\":null");
                    String t1 = field(first.body(), "token");
                    assertThat(sendAs(client, t1, "GET", base + "/pier", null).statusCode())
                            .as("its own token reaches it at once, no restart")
                            .isEqualTo(200);
                    assertThat(sendAs(client, t1, "GET", base + "/default", null)
                                    .statusCode())
                            .as("and only it")
                            .isEqualTo(404);

                    var second = send(client, "POST", base + "/pier/api-token/rotate", "{\"overlap\": \"1h\"}", null);
                    assertThat(second.statusCode()).as(second.body()).isEqualTo(200);
                    String t2 = field(second.body(), "token");
                    assertThat(second.body()).doesNotContain("\"previousUntil\":null");
                    assertThat(sendAs(client, t2, "GET", base + "/pier", null).statusCode())
                            .isEqualTo(200);
                    assertThat(sendAs(client, t1, "GET", base + "/pier", null).statusCode())
                            .as("the previous one, during its overlap")
                            .isEqualTo(200);
                    assertThat(send(client, "POST", base + "/pier/api-token/rotate", "{}", null)
                                    .statusCode())
                            .as("again while the previous one is accepted: end that overlap first")
                            .isEqualTo(409);
                    assertThat(sendAs(client, t2, "POST", base + "/pier/api-token/rotate", "{}")
                                    .statusCode())
                            .as("its own token rotates nothing")
                            .isEqualTo(403);

                    assertThat(send(client, "POST", base + "/pier/api-token/end-overlap", null, null)
                                    .statusCode())
                            .isEqualTo(200);
                    assertThat(sendAs(client, t1, "GET", base + "/pier", null).statusCode())
                            .as("the overlap ended: the previous one reaches nothing")
                            .isEqualTo(401);
                    assertThat(sendAs(client, t2, "GET", base + "/pier", null).statusCode())
                            .isEqualTo(200);

                    String read =
                            sendAs(client, TOKEN, "GET", base + "/pier", null).body();
                    assertThat(read).as("never answered again").doesNotContain(t2);
                    try (Connection c = postgres.connect();
                            var rs = c.createStatement()
                                    .executeQuery("SELECT secret FROM radiusward_config.virtual_server_setting_secret"
                                            + " WHERE name = 'pier' AND key = 'api.token'")) {
                        assertThat(rs.next()).as("stored sealed").isTrue();
                        assertThat(new String(rs.getBytes(1), StandardCharsets.ISO_8859_1))
                                .doesNotContain(t2);
                    }
                    assertThat(send(client, "POST", base + "/default/api-token/rotate", "{}", null)
                                    .statusCode())
                            .as("one of the file: changed there")
                            .isEqualTo(409);
                    assertThat(send(client, "POST", base + "/pier/api-token/rotate", "{\"overlap\": \"soon\"}", null)
                                    .statusCode())
                            .isEqualTo(422);
                    assertThat(send(client, "POST", base + "/nowhere/api-token/rotate", "{}", null)
                                    .statusCode())
                            .isEqualTo(404);
                } finally {
                    http.stop(0);
                }
            }
        }
    }

    private static java.net.http.HttpResponse<String> sendAs(
            java.net.http.HttpClient client, String token, String method, String url, String body) throws Exception {
        return client.send(
                java.net.http.HttpRequest.newBuilder(java.net.URI.create(url))
                        .header("Authorization", "Bearer " + token)
                        .method(
                                method,
                                body == null
                                        ? java.net.http.HttpRequest.BodyPublishers.noBody()
                                        : java.net.http.HttpRequest.BodyPublishers.ofString(body))
                        .build(),
                java.net.http.HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void theOverlapIsCheckedByTheStatementThatRotates() throws Exception {
        ConfigJdbc one = store();
        ConfigJdbc two = store();
        try {
            byte[] original = {1, 1, 1};
            one.create("harbour", Map.of("accounting.port", "0"), "test", original, Map.of());
            java.time.Instant now = java.time.Instant.now();
            java.time.Instant until = now.plusSeconds(3600);

            assertThat(one.rotate("harbour", new byte[] {2, 2, 2}, until, now)).isEqualTo(ConfigStore.Rotation.ROTATED);
            assertThat(two.rotate("harbour", new byte[] {3, 3, 3}, until, now))
                    .as("the other server, which also saw no overlap a moment ago")
                    .isEqualTo(ConfigStore.Rotation.OVERLAP);
            try (Connection c = connect();
                    java.sql.ResultSet r = c.createStatement()
                            .executeQuery("SELECT secret, previous FROM radiusward_config.virtual_server_secret")) {
                assertThat(r.next()).isTrue();
                assertThat(r.getBytes(1)).containsExactly(2, 2, 2);
                assertThat(r.getBytes(2)).as("still accepted").containsExactly(1, 1, 1);
            }
            assertThat(two.rotate("harbour", new byte[] {3, 3, 3}, until.plusSeconds(3600), until))
                    .as("once the overlap has ended")
                    .isEqualTo(ConfigStore.Rotation.ROTATED);
            assertThat(two.rotate("nowhere", new byte[] {4}, until, now)).isEqualTo(ConfigStore.Rotation.NO_SECRET);
        } finally {
            one.close();
            two.close();
        }
    }

    private static ConfigJdbc store() {
        return new ConfigJdbc(
                postgres.url(), postgres.user(), postgres.password(), io.radiusward.export.SqlMigrations.Manage.AUTO);
    }

    private static java.net.http.HttpResponse<String> get(java.net.http.HttpClient client, String url)
            throws Exception {
        return send(client, "GET", url, null, null);
    }

    private static java.net.http.HttpResponse<String> send(
            java.net.http.HttpClient client, String method, String url, String body, String ifMatch) throws Exception {
        java.net.http.HttpRequest.Builder b = java.net.http.HttpRequest.newBuilder(java.net.URI.create(url))
                .header("Authorization", "Bearer " + TOKEN)
                .method(
                        method,
                        body == null
                                ? java.net.http.HttpRequest.BodyPublishers.noBody()
                                : java.net.http.HttpRequest.BodyPublishers.ofString(body));
        if (ifMatch != null) {
            b.header("If-Match", ifMatch);
        }
        return client.send(b.build(), java.net.http.HttpResponse.BodyHandlers.ofString());
    }

    private static String field(String json, String name) {
        java.util.regex.Matcher m =
                java.util.regex.Pattern.compile("\"" + name + "\":\"([^\"]*)\"").matcher(json);
        assertThat(m.find()).as(name + " in " + json).isTrue();
        return m.group(1);
    }

    private static ConfigSource jdbc(Config file) {
        return new ConfigJdbc(
                file.string("config.sql.url"),
                file.string("config.sql.user"),
                file.string("config.sql.password"),
                io.radiusward.export.SqlMigrations.Manage.AUTO);
    }

    /** The code of the answer to one Access-Request for nemo signed with {@code secret}; -1 for none. */
    private static int decide(int port, byte[] secret) {
        return Logins.pap(port, secret);
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import io.radiusward.testing.Await;
import io.radiusward.testing.Postgres;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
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
 * {@code GET /loaded} (ADR 0080): what every server loaded, its TACACS+ rules file and NAS entries, and whether they are
 * the same on every server that reports; a rules file that does not parse shows why, while the rules in use stay.
 */
class LoadedApiIT {

    private static final String TOKEN = "a-config-token-of-16";
    private static final String MARINA_TOKEN = "marina-own-token-16";

    @TempDir
    Path dir;

    private static Postgres postgres;

    @BeforeAll
    static void database() {
        postgres = Postgres.start();
    }

    @AfterAll
    static void stop() {
        if (postgres != null) {
            postgres.close();
        }
    }

    @AfterEach
    void emptied() throws Exception {
        try (Connection c = postgres.connect();
                java.sql.Statement st = c.createStatement()) {
            st.execute("DROP SCHEMA IF EXISTS radiusward_config CASCADE");
        }
    }

    @Test
    void everyServersRulesFileAndNasEntriesAreComparedAndARefusedChangeSaysWhy() throws Exception {
        Path users = Files.writeString(dir.resolve("users"), "nemo    Cleartext-Password := \"arctangent\"\n");
        Path rules = Files.writeString(dir.resolve("tacacs.rules"), "nemo priv-lvl=15\n");
        io.radiusward.testing.TestPki pki = new io.radiusward.testing.TestPki(dir, "loaded");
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
                Map.entry("tacacs.enabled", "true"),
                Map.entry("tacacs.plain.port", "0"),
                Map.entry("tacacs.tls.port", "0"),
                Map.entry("tacacs.tls.certificate", pki.serverPem.toString()),
                Map.entry("tacacs.tls.key", pki.serverKey.toString()),
                Map.entry("tacacs.tls.ca", pki.caPem.toString()),
                Map.entry("tacacs.rules", rules.toString()),
                Map.entry("tacacs.rules.reload.interval", "100ms"),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "local-secret"),
                Map.entry("nas.local.tacacs", "true"),
                Map.entry("nas.local.tacacs.key", "tacacs-key-0123456789"),
                Map.entry("virtual-server.marina.accounting.port", "0"),
                Map.entry("virtual-server.marina.auth.port", "0"),
                Map.entry("virtual-server.marina.api.token", MARINA_TOKEN),
                Map.entry("config.sql.url", postgres.url()),
                Map.entry("config.sql.user", postgres.user()),
                Map.entry("config.sql.password", postgres.password()),
                Map.entry("config.sql.poll", "200ms")));
        Config file = Config.of(settings);
        try (ConfigDatabase db = ConfigDatabase.from(file)) {
            Config start = db.atStart(file, Duration.ofSeconds(10), ServerMain::check);
            try (RadiusServer radius = RadiusServer.fromConfig(start, NasRegistry.from(start), AuthPlugins.NONE)) {
                radius.configDatabase(db);
                db.loaded(radius::loadedReports);
                db.start(radius::reload, 1, radius::portRows);
                ApiTokens tokens = ApiTokens.of("config.api.token", TOKEN, radius.virtualServers());
                com.sun.net.httpserver.HttpServer http =
                        com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
                http.createContext("/loaded", new LoadedApi(tokens, radius));
                http.start();
                try (HttpClient client = HttpClient.newHttpClient()) {
                    String api = "http://127.0.0.1:" + http.getAddress().getPort() + "/loaded";
                    String sha = TacacsRulesFile.sha256(
                            "nemo priv-lvl=15\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    String own = get(client, api, TOKEN).body();
                    assertThat(own)
                            .as("its rules file and NAS entries, the same everywhere it is alone: " + own)
                            .contains("{\"serverId\":1,\"self\":true,\"stale\":false,\"nas\":{\"entries\":1,")
                            .contains("\"tacacs\":{\"path\":\"" + rules + "\",\"rules\":1,\"sha256\":\"" + sha + "\"")
                            .contains("\"same\":{\"nas\":true,\"tacacs\":true}")
                            .doesNotContain("local-secret")
                            .doesNotContain("tacacs-key-0123456789");
                    assertThat(get(client, api, MARINA_TOKEN).statusCode())
                            .as("every virtual server's: a virtual server's token sees none of it")
                            .isEqualTo(403);
                    assertThat(get(client, api, "wrong-token-0123456789").statusCode())
                            .isEqualTo(401);

                    Await.until(
                            Duration.ofSeconds(10),
                            "server 1's report in the database",
                            () -> row("SELECT report FROM radiusward_config.server_loaded_state WHERE server_id = 1"
                                            + " AND what = 'tacacs'")
                                    .contains(sha));
                    try (Connection c = postgres.connect();
                            java.sql.Statement st = c.createStatement()) {
                        st.execute("INSERT INTO radiusward_config.server_loaded_state (server_id, what, report,"
                                + " updated_at) VALUES (3, 'tacacs', '{\"rules\":9,\"sha256\":\"0000\"}', now() -"
                                + " interval '10 minutes')");
                    }
                    assertThat(get(client, api, TOKEN).body())
                            .as("a server that stopped reporting is shown, not compared")
                            .contains("{\"serverId\":3,\"self\":false,\"stale\":true,")
                            .contains("\"same\":{\"nas\":true,\"tacacs\":true}");
                    try (Connection c = postgres.connect();
                            java.sql.Statement st = c.createStatement()) {
                        st.execute("INSERT INTO radiusward_config.server_loaded_state (server_id, what, report)"
                                + " VALUES (2, 'tacacs', '{\"rules\":3,\"sha256\":\"ffff\"}')");
                    }
                    String two = get(client, api, TOKEN).body();
                    assertThat(two)
                            .as("another file on server 2: not the same")
                            .contains("{\"serverId\":2,\"self\":false,\"stale\":false,")
                            .contains("\"tacacs\":{\"rules\":3,\"sha256\":\"ffff\"}")
                            .contains("\"same\":{\"nas\":true,\"tacacs\":false}");

                    try (Connection c = postgres.connect();
                            java.sql.Statement st = c.createStatement()) {
                        st.execute("INSERT INTO radiusward_config.server_loaded_state (server_id, what, report)"
                                + " VALUES (2, 'nas', '{\"entries\":7,\"sha256\":\"eeee\"}')");
                    }
                    assertThat(get(client, api, TOKEN).body())
                            .as("other NAS entries on server 2: not the same either")
                            .contains("\"same\":{\"nas\":false,\"tacacs\":false}");
                    assertThat(client.send(
                                            HttpRequest.newBuilder(URI.create(api))
                                                    .header("Authorization", "Bearer " + TOKEN)
                                                    .POST(HttpRequest.BodyPublishers.noBody())
                                                    .build(),
                                            HttpResponse.BodyHandlers.ofString())
                                    .statusCode())
                            .as("read-only: what a server loaded comes from its configuration")
                            .isEqualTo(405);

                    Files.writeString(rules, "nemo priv-lvl=15\nbob color=red\n");
                    Files.setLastModifiedTime(rules, FileTime.fromMillis(System.currentTimeMillis() + 10_000));
                    Await.until(
                            Duration.ofSeconds(10),
                            "the refused change reported",
                            () -> get(client, api, TOKEN).body().contains("\"refused\":"));
                    String refused = get(client, api, TOKEN).body();
                    assertThat(refused)
                            .as("why, with its line, and the rules in use unchanged: " + refused)
                            .contains("line 2")
                            .contains("\"rules\":1,\"sha256\":\"" + sha + "\"");
                }
                http.stop(0);
            }
        }
    }

    private static HttpResponse<String> get(HttpClient client, String url, String token) {
        try {
            return client.send(
                    HttpRequest.newBuilder(URI.create(url))
                            .header("Authorization", "Bearer " + token)
                            .GET()
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String row(String sql) {
        try (Connection c = postgres.connect();
                java.sql.Statement st = c.createStatement();
                var rs = st.executeQuery(sql)) {
            return rs.next() ? rs.getString(1) : "";
        } catch (Exception e) {
            return "";
        }
    }
}

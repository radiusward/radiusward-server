/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.radiusward.client.RadiusClient;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.Await;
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
 * A virtual server's realms and home servers kept in the configuration database (ADR 0078): written through {@code
 * /virtual-servers}, its home server's secret sealed, proxied at once, and changed again without a restart.
 */
@Epic("Proxying")
@Feature("Reloading")
class ProxyReloadDatabaseIT {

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

    /** A test's steps against a running server with the API and a configuration database. */
    interface Scenario {
        void run(HttpClient client, String root, RadiusServer radius, ConfigDatabase db) throws Exception;
    }

    private void run(Map<String, String> more, Scenario scenario) throws Exception {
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
                Map.entry("nas.local.address", "10.9.9.9"),
                Map.entry("nas.local.secret", "local-secret"),
                Map.entry("virtual-server.marina.accounting.port", "0"),
                Map.entry("virtual-server.marina.auth.port", "0"),
                Map.entry("virtual-server.marina.api.token", MARINA_TOKEN),
                Map.entry("config.sql.url", postgres.url()),
                Map.entry("config.sql.user", postgres.user()),
                Map.entry("config.sql.password", postgres.password()),
                Map.entry("config.sql.poll", "200ms"),
                Map.entry("config.secrets.key-file", key.toString())));
        settings.putAll(more);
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
                ProxyApi proxyApi = new ProxyApi(tokens, radius);
                http.createContext("/proxy", proxyApi);
                http.createContext("/pools", proxyApi);
                db.drained(radius::drained);
                db.refreshDrained();
                http.start();
                try (HttpClient client = HttpClient.newHttpClient()) {
                    scenario.run(client, "http://127.0.0.1:" + http.getAddress().getPort(), radius, db);
                } finally {
                    http.stop(0);
                }
            }
        }
    }

    private static int login(int port, String secret, String user) {
        try (RadiusClient client = RadiusClient.udp("127.0.0.1", port, secret)
                .timeout(Duration.ofMillis(2_000))
                .retries(0)) {
            return client.pap(user, "pw")
                    .map(io.radiusward.client.Response::code)
                    .orElse(-1);
        }
    }

    private static HttpResponse<String> send(HttpClient client, String method, String url, String body, String ifMatch)
            throws Exception {
        java.net.http.HttpRequest.Builder b = java.net.http.HttpRequest.newBuilder(java.net.URI.create(url));
        if (ifMatch != null) {
            b.header("If-Match", ifMatch);
        }
        b.header("Authorization", "Bearer " + TOKEN)
                .header("Content-Type", "application/json")
                .method(
                        method,
                        body == null
                                ? java.net.http.HttpRequest.BodyPublishers.noBody()
                                : java.net.http.HttpRequest.BodyPublishers.ofString(body));
        return client.send(b.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private static String field(String json, String name) {
        java.util.regex.Matcher m =
                java.util.regex.Pattern.compile("\"" + name + "\":\"([^\"]*)\"").matcher(json);
        assertThat(m.find()).as(name + " in " + json).isTrue();
        return m.group(1);
    }

    @Test
    void aVirtualServersRealmsWrittenToTheDatabaseAreProxiedAtOnceAndChangedWithoutARestart() throws Exception {
        try (FakeHomeServer a = new FakeHomeServer("secret-a");
                FakeHomeServer b = new FakeHomeServer("secret-b")) {
            run(Map.of(), (client, root, radius, db) -> {
                String settings = "\"accounting.port\": 0, \"auth.port\": 0, \"catch-all.address\": \"127.0.0.0/8\","
                        + " \"proxy.enabled\": \"true\", \"proxy.timeout\": \"300ms\","
                        + " \"pool.pp.servers\": \"ph\", \"realm.pier.name\": \"pier.example\","
                        + " \"realm.pier.pool\": \"pp\", \"home.ph.address\": \"127.0.0.1:";
                var plain = send(
                        client,
                        "POST",
                        root + "/virtual-servers",
                        "{\"name\": \"pier\", \"settings\": {" + settings + a.port()
                                + "\", \"home.ph.secret\": \"secret-a\"}}",
                        null);
                assertThat(plain.statusCode())
                        .as("a home server's secret in clear settings is refused: " + plain.body())
                        .isEqualTo(422);
                assertThat(plain.body()).contains("home.ph.secret");

                var created = send(
                        client,
                        "POST",
                        root + "/virtual-servers",
                        "{\"name\": \"pier\", \"settings\": {" + settings + a.port()
                                + "\"}, \"secrets\": {\"home.ph.secret\": \"secret-a\"}}",
                        null);
                assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
                String nasSecret = field(created.body(), "secret");
                try (Connection c = postgres.connect();
                        var rs = c.createStatement()
                                .executeQuery("SELECT secret FROM radiusward_config.virtual_server_setting_secret"
                                        + " WHERE key = 'home.ph.secret'")) {
                    assertThat(rs.next()).as("kept sealed apart").isTrue();
                    assertThat(new String(rs.getBytes(1), StandardCharsets.ISO_8859_1))
                            .doesNotContain("secret-a");
                }
                Await.until(Duration.ofSeconds(5), "pier's port open", () -> radius.authPort("pier") > 0);
                int pier = radius.authPort("pier");
                assertThat(login(pier, nasSecret, "alice@pier.example"))
                        .as("proxied at once, the sealed secret opened")
                        .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                assertThat(a.requests).hasSize(1);

                var read = send(client, "GET", root + "/virtual-servers/pier", null, null);
                String version = read.headers().firstValue("ETag").orElseThrow();
                var moved = send(
                        client,
                        "PUT",
                        root + "/virtual-servers/pier",
                        "{\"settings\": {" + settings + b.port()
                                + "\"}, \"secrets\": {\"home.ph.secret\": \"secret-b\"}}",
                        version);
                assertThat(moved.statusCode()).as(moved.body()).isEqualTo(200);
                assertThat(login(pier, nasSecret, "alice@pier.example"))
                        .as("its home server moved, no restart")
                        .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                assertThat(b.requests).hasSize(1);
                assertThat(a.requests).hasSize(1);
            });
        }
    }

    @Test
    void aDrainedHomeServerGetsNoRequestsKeepsItsStatusChecksAndComesBackWhenResumed() throws Exception { // ADR 0079
        try (FakeHomeServer a = new FakeHomeServer("secret-a");
                FakeHomeServer b = new FakeHomeServer("secret-b")) {
            run(
                    Map.ofEntries(
                            Map.entry("proxy.enabled", "true"),
                            Map.entry("proxy.timeout", "300ms"),
                            Map.entry("proxy.status.interval", "200ms"),
                            Map.entry("home.ha.address", "127.0.0.1:" + a.port()),
                            Map.entry("home.ha.secret", "secret-a"),
                            Map.entry("home.hb.address", "127.0.0.1:" + b.port()),
                            Map.entry("home.hb.secret", "secret-b"),
                            Map.entry("pool.partner.servers", "ha, hb"),
                            Map.entry("realm.partner.name", "partner.example"),
                            Map.entry("realm.partner.pool", "partner"),
                            Map.entry("nas.local.address", "127.0.0.1"),
                            Map.entry("nas.local.secret", "local-secret-16ch")),
                    (client, root, radius, db) -> {
                        int port = radius.authPort();
                        assertThat(login(port, "local-secret-16ch", "alice@partner.example"))
                                .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                        assertThat(a.requests).as("failover: the first").hasSize(1);

                        var drained = send(client, "POST", root + "/proxy/homes/ha/drain", null, null);
                        assertThat(drained.statusCode()).as(drained.body()).isEqualTo(200);
                        assertThat(drained.body()).contains("\"drained\":true");
                        assertThat(login(port, "local-secret-16ch", "alice@partner.example"))
                                .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                        assertThat(b.requests)
                                .as("applied here at once: the next one")
                                .hasSize(1);
                        assertThat(a.requests).hasSize(1);
                        int probes = a.statusServers.get();
                        Await.until(Duration.ofSeconds(5), "ha still checked", () -> a.statusServers.get() > probes);
                        assertThat(send(client, "GET", root + "/proxy", null, null)
                                        .body())
                                .containsPattern("\"name\":\"ha\"[^}]*\"alive\":true,\"drained\":true");
                        try (Connection c = postgres.connect();
                                var rs = c.createStatement()
                                        .executeQuery("SELECT drained_by FROM radiusward_config.home_server_drain")) {
                            assertThat(rs.next())
                                    .as("kept: a restart keeps it drained")
                                    .isTrue();
                            assertThat(rs.getString(1)).isEqualTo("config.api.token");
                        }

                        var resumed = send(client, "POST", root + "/proxy/homes/ha/resume", null, null);
                        assertThat(resumed.statusCode()).isEqualTo(200);
                        assertThat(login(port, "local-secret-16ch", "alice@partner.example"))
                                .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                        assertThat(a.requests).as("back in its pool").hasSize(2);

                        try (Connection c = postgres.connect()) { // drained by another server
                            c.createStatement()
                                    .executeUpdate("INSERT INTO radiusward_config.home_server_drain (home, drained_by)"
                                            + " VALUES ('ha', 'server 2')");
                        }
                        Await.until(Duration.ofSeconds(10), "taken at the next poll", () -> {
                            int before = b.requests.size();
                            login(port, "local-secret-16ch", "alice@partner.example");
                            return b.requests.size() > before; // until then logins still reach ha
                        });
                        int atHa = a.requests.size();
                        assertThat(login(port, "local-secret-16ch", "alice@partner.example"))
                                .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                        assertThat(a.requests)
                                .as("drained by the other server's row")
                                .hasSize(atHa);
                        try (Connection c = postgres.connect()) {
                            c.createStatement()
                                    .executeUpdate("INSERT INTO radiusward_config.home_server_drain (home)"
                                            + " VALUES ('hb')");
                        }
                        db.refreshDrained();
                        assertThat(login(port, "local-secret-16ch", "alice@partner.example"))
                                .as("every home server of the pool drained: no answer, the NAS asks again")
                                .isEqualTo(-1);

                        assertThat(send(client, "POST", root + "/proxy/homes/nope/drain", null, null)
                                        .statusCode())
                                .isEqualTo(404);
                    });
        }
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.radiusward.common.config.Config;
import io.radiusward.testing.Postgres;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code /pools} and {@code /proxy} (S13) with PostgreSQL: each pool as configured, how many of its addresses are in
 * use by a lease or an open session, and its leases found by address, user or device; read-only.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
class ProxyApiIT {

    private static final String TOKEN = "a-config-token-of-16";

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

    @Test
    void poolsShowTheirUseAndLeasesAndNothingIsWritten() throws Exception {
        try (Connection c = postgres.connect();
                java.sql.Statement st = c.createStatement()) {
            st.execute("DROP TABLE IF EXISTS ip_pool");
            st.execute("DROP TABLE IF EXISTS accounting_session");
            st.execute("CREATE TABLE accounting_session (session_key text, user_name text, calling_station_id text,"
                    + " framed_ip inet, nas_ip inet, started_at timestamptz, stopped_at timestamptz, nas_id integer)");
        }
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
                Map.entry("auth.pools", "vpn, campus-v6"),
                Map.entry("auth.pool.vpn.range", "10.20.64.10-10.20.64.19"),
                Map.entry("auth.pool.campus-v6.prefix", "2001:db8:40::/60"),
                Map.entry("auth.pool.campus-v6.exhausted", "accept"),
                Map.entry("auth.pool.sql.url", postgres.url()),
                Map.entry("auth.pool.sql.user", postgres.user()),
                Map.entry("auth.pool.sql.password", postgres.password()),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "local-secret")));
        Config config = Config.of(settings);
        try (RadiusServer radius = RadiusServer.fromConfig(config, NasRegistry.from(config), AuthPlugins.NONE)) {
            try (Connection c = postgres.connect();
                    java.sql.Statement st = c.createStatement()) {
                // one held by its lease (a login whose Start has not arrived), one by an open session
                st.execute("UPDATE ip_pool SET device = 'aa-bb-cc-00-00-01', user_name = 'd.silva', expires_at ="
                        + " now() + interval '5 minutes' WHERE pool = 'vpn' AND address = '10.20.64.10'");
                st.execute("UPDATE ip_pool SET device = 'aa-bb-cc-00-00-02', user_name = 'i.novak' WHERE pool ="
                        + " 'vpn' AND address = '10.20.64.11'");
                int local = radius.registry().clients().stream()
                        .filter(n -> n.name().equals("local"))
                        .findFirst()
                        .orElseThrow()
                        .id();
                st.execute("INSERT INTO accounting_session VALUES ('s-1', 'i.novak', 'aa-bb-cc-00-00-02',"
                        + " '10.20.64.11', '10.0.0.2', now() - interval '1 hour', NULL, " + local + ")");
                st.execute("INSERT INTO accounting_session VALUES ('s-0', 'gone', 'aa-bb-cc-00-00-03',"
                        + " '10.20.64.12', '10.0.0.2', now() - interval '2 hours', now() - interval '1 hour', NULL)");
                // an open session of a NAS entry no longer configured here: its lease names no virtual server
                st.execute("INSERT INTO accounting_session VALUES ('s-2', 'k.ivanova', 'aa-bb-cc-00-00-04',"
                        + " '10.20.64.13', '10.0.0.9', now() - interval '3 hours', NULL, " + (local + 1) + ")");
            }
            ApiTokens tokens = ApiTokens.of("config.api.token", TOKEN, radius.virtualServers());
            com.sun.net.httpserver.HttpServer http =
                    com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            ProxyApi api = new ProxyApi(tokens, radius);
            http.createContext("/pools", api);
            http.createContext("/proxy", api);
            http.start();
            try (HttpClient client = HttpClient.newHttpClient()) {
                String root = "http://127.0.0.1:" + http.getAddress().getPort();
                String pools = get(client, root + "/pools").body();
                assertThat(pools)
                        .as("each pool as configured, with how many are in use: " + pools)
                        .contains(
                                "{\"name\":\"vpn\",\"virtualServers\":[\"default\"],\"ranges\":[\"10.20.64.10-10.20.64.19\"],"
                                        + "\"attribute\":\"Framed-IP-Address\",\"size\":10,\"leaseSeconds\":300,"
                                        + "\"whenEmpty\":\"reject\",\"sessions\":true,\"inUse\":3}")
                        .contains(
                                "{\"name\":\"campus-v6\",\"virtualServers\":[\"default\"],\"ranges\":[],"
                                        + "\"prefix\":\"2001:db8:40::/60\",\"length\":64,\"attribute\":\"Delegated-IPv6-Prefix\","
                                        + "\"size\":16,\"leaseSeconds\":300,\"whenEmpty\":\"accept\",\"sessions\":true,\"inUse\":0}");

                String leases = get(client, root + "/pools/vpn/leases").body();
                assertThat(leases)
                        .as("the lease and the open session; not the closed one")
                        .contains("{\"address\":\"10.20.64.10\",\"user\":\"d.silva\",\"device\":\"aa-bb-cc-00-00-01\","
                                + "\"heldUntil\":")
                        .contains("{\"address\":\"10.20.64.11\",\"user\":\"i.novak\",\"device\":\"aa-bb-cc-00-00-02\","
                                + "\"nas\":\"10.0.0.2\",\"virtualServer\":\"default\",\"since\":")
                        .contains("{\"address\":\"10.20.64.13\",\"user\":\"k.ivanova\",\"nas\":\"10.0.0.9\",\"since\":")
                        .doesNotContain("10.20.64.12");
                String found = get(client, root + "/pools/vpn/leases?q=NOVAK").body();
                assertThat(found).contains("i.novak").doesNotContain("d.silva");
                assertThat(get(client, root + "/pools/vpn/leases?q=%25").body())
                        .as("a % is searched for, not a wildcard")
                        .isEqualTo("{\"pool\":\"vpn\",\"leases\":[]}");
                assertThat(get(client, root + "/pools/nope/leases").statusCode())
                        .isEqualTo(404);
                assertThat(get(client, root + "/proxy").body())
                        .as("no proxying: this server, no proxies")
                        .isEqualTo("{\"servers\":[{\"serverId\":1,\"self\":true,\"stale\":false,\"proxies\":[]}]}");
                var post = client.send(
                        java.net.http.HttpRequest.newBuilder(java.net.URI.create(root + "/pools"))
                                .header("Authorization", "Bearer " + TOKEN)
                                .POST(java.net.http.HttpRequest.BodyPublishers.noBody())
                                .build(),
                        HttpResponse.BodyHandlers.ofString());
                assertThat(post.statusCode()).as("no operation there").isEqualTo(404);

                // ADR 0079: a held lease freed at once; one with an open session never
                assertThat(post(client, root + "/pools/vpn/leases/10.20.64.11/release")
                                .statusCode())
                        .as("i.novak's session is open: Disconnect ends it, its Stop frees the address")
                        .isEqualTo(409);
                var released = post(client, root + "/pools/vpn/leases/10.20.64.10/release");
                assertThat(released.statusCode()).as(released.body()).isEqualTo(200);
                assertThat(released.body()).contains("\"released\":true");
                assertThat(get(client, root + "/pools/vpn/leases").body())
                        .as("free: no longer listed")
                        .doesNotContain("10.20.64.10")
                        .contains("10.20.64.11");
                try (Connection c = postgres.connect();
                        java.sql.Statement st = c.createStatement();
                        var rs = st.executeQuery("SELECT device FROM ip_pool WHERE address = '10.20.64.10'")) {
                    rs.next();
                    assertThat(rs.getString(1))
                            .as("the device keeps it first, if it asks again")
                            .isEqualTo("aa-bb-cc-00-00-01");
                }
                assertThat(post(client, root + "/pools/vpn/leases/10.20.64.10/release")
                                .statusCode())
                        .as("free already")
                        .isEqualTo(409);
                assertThat(post(client, root + "/pools/vpn/leases/10.99.0.1/release")
                                .statusCode())
                        .as("not of the pool")
                        .isEqualTo(404);
                assertThat(post(client, root + "/pools/vpn/leases/not-an-address/release")
                                .statusCode())
                        .isEqualTo(404);
                assertThat(post(client, root + "/pools/nope/leases/10.20.64.10/release")
                                .statusCode())
                        .isEqualTo(404);
                assertThat(get(client, root + "/pools", "wrong-token-of-16-x").statusCode())
                        .isEqualTo(401);
            } finally {
                http.stop(0);
            }
        }
    }

    private static final String PIER_TOKEN = "pier-own-token-0016";

    @org.junit.jupiter.params.ParameterizedTest(name = "auth.pool.sessions={0}")
    @org.junit.jupiter.params.provider.ValueSource(booleans = {true, false})
    void aLeaseNamesItsSessionsVirtualServerAndAVirtualServersTokenChangesNothing(boolean sessions) throws Exception {
        try (Connection c = postgres.connect();
                java.sql.Statement st = c.createStatement()) {
            st.execute("DROP TABLE IF EXISTS ip_pool");
            st.execute("DROP TABLE IF EXISTS accounting_session");
            st.execute("CREATE TABLE accounting_session (session_key text, user_name text, calling_station_id text,"
                    + " framed_ip inet, nas_ip inet, started_at timestamptz, stopped_at timestamptz, nas_id integer)");
        }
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
                Map.entry("auth.pools", "vpn"),
                Map.entry("auth.pool.vpn.range", "10.20.64.10-10.20.64.19"),
                Map.entry("auth.pool.sessions", Boolean.toString(sessions)),
                Map.entry("auth.pool.sql.url", postgres.url()),
                Map.entry("auth.pool.sql.user", postgres.user()),
                Map.entry("auth.pool.sql.password", postgres.password()),
                Map.entry("virtual-server.pier.accounting.port", "0"),
                Map.entry("virtual-server.pier.auth.port", "0"),
                Map.entry("virtual-server.pier.api.token", PIER_TOKEN),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "local-secret"),
                Map.entry("nas.pier-ap.address", "10.0.5.1"),
                Map.entry("nas.pier-ap.secret", "pier-secret"),
                Map.entry("nas.pier-ap.virtual-server", "pier")));
        Config config = Config.of(settings);
        try (RadiusServer radius = RadiusServer.fromConfig(config, NasRegistry.from(config), AuthPlugins.NONE)) {
            int pierAp = radius.registry().clients().stream()
                    .filter(n -> n.name().equals("pier-ap"))
                    .findFirst()
                    .orElseThrow()
                    .id();
            try (Connection c = postgres.connect();
                    java.sql.Statement st = c.createStatement()) {
                st.execute("UPDATE ip_pool SET device = 'aa-bb-cc-00-00-05', user_name = 'p.lee' WHERE pool = 'vpn'"
                        + " AND address = '10.20.64.15'");
                st.execute("INSERT INTO accounting_session VALUES ('s-5', 'p.lee', 'aa-bb-cc-00-00-05', '10.20.64.15',"
                        + " '10.0.5.1', now() - interval '1 hour', NULL, " + pierAp + ")");
                st.execute("UPDATE ip_pool SET device = 'aa-bb-cc-00-00-06', user_name = 'q.held', expires_at ="
                        + " now() + interval '5 minutes' WHERE pool = 'vpn' AND address = '10.20.64.16'");
            }
            ApiTokens tokens = ApiTokens.of("config.api.token", TOKEN, radius.virtualServers());
            com.sun.net.httpserver.HttpServer http =
                    com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            ProxyApi api = new ProxyApi(tokens, radius);
            http.createContext("/pools", api);
            http.createContext("/proxy", api);
            http.start();
            try (HttpClient client = HttpClient.newHttpClient()) {
                String root = "http://127.0.0.1:" + http.getAddress().getPort();
                String leases = get(client, root + "/pools/vpn/leases").body();
                if (sessions) {
                    assertThat(leases)
                            .as("an open session on pier's NAS entry: pier's")
                            .contains("\"address\":\"10.20.64.15\",\"user\":\"p.lee\",\"device\":\"aa-bb-cc-00-00-05\","
                                    + "\"nas\":\"10.0.5.1\",\"virtualServer\":\"pier\"");
                } else {
                    assertThat(leases)
                            .as("sessions not read: only the held lease, and no session's virtual server")
                            .contains("\"address\":\"10.20.64.16\",\"user\":\"q.held\"")
                            .doesNotContain("10.20.64.15")
                            .doesNotContain("\"virtualServer\"");
                }
                var refused = client.send(
                        java.net.http.HttpRequest.newBuilder(
                                        java.net.URI.create(root + "/pools/vpn/leases/10.20.64.16/release"))
                                .header("Authorization", "Bearer " + PIER_TOKEN)
                                .POST(java.net.http.HttpRequest.BodyPublishers.noBody())
                                .build(),
                        HttpResponse.BodyHandlers.ofString());
                assertThat(refused.statusCode())
                        .as("a virtual server's token releases nothing: the pools are every virtual server's")
                        .isEqualTo(403);
                assertThat(get(client, root + "/pools/vpn/leases").body())
                        .as("still held")
                        .contains("10.20.64.16");
                com.sun.net.httpserver.HttpServer tacacs =
                        com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
                tacacs.createContext("/tacacs/", new TacacsApi(tokens, radius));
                tacacs.createContext("/loaded", new LoadedApi(tokens, radius));
                tacacs.start();
                try {
                    assertThat(get(
                                            client,
                                            "http://127.0.0.1:"
                                                    + tacacs.getAddress().getPort() + "/tacacs/rules")
                                    .statusCode())
                            .as("a server without TACACS+ has no rules file to show")
                            .isEqualTo(404);
                    String loaded = get(
                                    client,
                                    "http://127.0.0.1:" + tacacs.getAddress().getPort() + "/loaded")
                            .body();
                    assertThat(loaded)
                            .as("no configuration database: this server alone; no TACACS+: no rules file to compare")
                            .startsWith("{\"servers\":[{\"serverId\":1,\"self\":true,\"stale\":false,\"nas\":")
                            .contains("\"same\":{\"nas\":true}")
                            .doesNotContain("\"tacacs\"")
                            .doesNotContain("\"serverId\":2");
                } finally {
                    tacacs.stop(0);
                }
                assertThat(post(client, root + "/proxy/homes/a/drain").statusCode())
                        .as("no configuration database: nowhere to keep a drain")
                        .isEqualTo(409);
                assertThat(post(client, root + "/pools/vpn/leases/10.20.64.16/release?virtual-server=nowhere")
                                .statusCode())
                        .as("a pool no such virtual server uses")
                        .isEqualTo(404);
                try (Connection c = postgres.connect();
                        java.sql.Statement st = c.createStatement()) {
                    st.execute("DROP TABLE ip_pool");
                }
                var unwritable = post(client, root + "/pools/vpn/leases/10.20.64.16/release?virtual-server=pier");
                assertThat(unwritable.statusCode())
                        .as("the pools' database cannot be written: " + unwritable.body())
                        .isEqualTo(503);
            } finally {
                http.stop(0);
            }
        }
    }

    private static HttpResponse<String> post(HttpClient client, String url) throws Exception {
        return client.send(
                java.net.http.HttpRequest.newBuilder(java.net.URI.create(url))
                        .header("Authorization", "Bearer " + TOKEN)
                        .POST(java.net.http.HttpRequest.BodyPublishers.noBody())
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }

    private static HttpResponse<String> get(HttpClient client, String url) throws Exception {
        return get(client, url, TOKEN);
    }

    private static HttpResponse<String> get(HttpClient client, String url, String token) throws Exception {
        return client.send(
                java.net.http.HttpRequest.newBuilder(java.net.URI.create(url))
                        .header("Authorization", "Bearer " + token)
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }
}

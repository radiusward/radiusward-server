/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import io.radiusward.testing.Postgres;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The users API over the writable SQL store in PostgreSQL (ADR 0083), not a stand-in: what the store's transactions,
 * locks and versions do reaches the API as the console sees it. Skipped without Docker, run in CI.
 */
class UsersApiPostgresIT {

    private static final String TOKEN = "config-token-of-the-test";
    private static final byte[] SECRET = "local-secret".getBytes(StandardCharsets.UTF_8);

    @TempDir
    Path dir;

    @Test
    void theApiOverTheSqlStoreAnswersConflictsAndRacesAsItSays() throws Exception {
        try (Postgres postgres = Postgres.start()) {
            try (Connection c = postgres.connect();
                    Statement st = c.createStatement()) {
                for (String t : new String[] {"radcheck", "radreply"}) {
                    st.execute("CREATE TABLE " + t + " (id serial PRIMARY KEY, username text NOT NULL,"
                            + " attribute text NOT NULL, op varchar(2) NOT NULL DEFAULT '==', value text NOT NULL)");
                }
                for (String t : new String[] {"radgroupcheck", "radgroupreply"}) {
                    st.execute("CREATE TABLE " + t + " (id serial PRIMARY KEY, groupname text NOT NULL,"
                            + " attribute text NOT NULL, op varchar(2) NOT NULL DEFAULT '==', value text NOT NULL)");
                }
                st.execute("CREATE TABLE radusergroup (id serial PRIMARY KEY, username text NOT NULL,"
                        + " groupname text NOT NULL, priority integer NOT NULL DEFAULT 1)");
            }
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
                    Map.entry("auth.store.staff.type", "sql"),
                    Map.entry("auth.store.staff.url", postgres.url()),
                    Map.entry("auth.store.staff.user", postgres.user()),
                    Map.entry("auth.store.staff.password", postgres.password()),
                    Map.entry("auth.store.staff.writable", "true"),
                    Map.entry("auth.cache.ttl", "0s"),
                    Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                    Map.entry("nas.local.address", "127.0.0.1"),
                    Map.entry("nas.local.secret", "local-secret")));
            Config config = Config.of(settings);
            try (RadiusServer radius = RadiusServer.fromConfig(
                    config,
                    NasRegistry.from(config),
                    AuthPlugins.NONE /* the SQL store: a built-in on the classpath */)) {
                ApiTokens tokens = ApiTokens.of("config.api.token", TOKEN, radius.virtualServers());
                com.sun.net.httpserver.HttpServer http =
                        com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
                http.setExecutor(Executors.newFixedThreadPool(8)); // requests at once, as from several consoles
                http.createContext("/users", new UsersApi(tokens, radius));
                http.start();
                try (HttpClient client = HttpClient.newHttpClient()) {
                    String api = "http://127.0.0.1:" + http.getAddress().getPort() + "/users";
                    int port = radius.authPort();

                    // a user added, read, changed with a stale version, deleted
                    var made = send(
                            client,
                            "POST",
                            api + "/staff",
                            "{\"name\":\"j.meyer\",\"password\":\"Pass-Word-1234\",\"groups\":\"staff\"}",
                            null);
                    assertThat(made.statusCode()).as(made.body()).isEqualTo(201);
                    long v1 = version(made.body());
                    assertThat(Logins.pap(port, SECRET, "j.meyer", "Pass-Word-1234"))
                            .as("the server reads what the API wrote")
                            .isEqualTo(2);
                    assertThat(send(client, "PUT", api + "/staff/j.meyer", "{\"groups\":\"\"}", "" + (v1 + 100))
                                    .statusCode())
                            .isEqualTo(412);

                    // a page is counted unless asked not to be
                    assertThat(send(client, "GET", api + "/staff?limit=1", null, null)
                                    .body())
                            .startsWith("{\"total\":1,\"users\":[{\"name\":\"j.meyer\"");
                    assertThat(send(client, "GET", api + "/staff?limit=1&total=false", null, null)
                                    .body())
                            .startsWith("{\"users\":[{\"name\":\"j.meyer\"");

                    // a group deleted gives its member a new version: a change read before is refused
                    assertThat(send(client, "POST", api + "/groups/staff", "{\"name\":\"staff\"}", null)
                                    .statusCode())
                            .as("there by its member already")
                            .isEqualTo(409);
                    var group = send(client, "GET", api + "/groups/staff/staff", null, null);
                    assertThat(group.statusCode()).as(group.body()).isEqualTo(200);
                    assertThat(send(client, "DELETE", api + "/groups/staff/staff", null, "" + version(group.body()))
                                    .statusCode())
                            .isEqualTo(204);
                    assertThat(send(client, "PUT", api + "/staff/j.meyer", "{\"groups\":\"staff\"}", "" + v1)
                                    .statusCode())
                            .as("the change would have brought the group back")
                            .isEqualTo(412);
                    long v2 = version(send(client, "GET", api + "/staff/j.meyer", null, null)
                            .body());
                    assertThat(send(client, "DELETE", api + "/staff/j.meyer", null, "" + v2)
                                    .statusCode())
                            .isEqualTo(204);
                    assertThat(send(client, "DELETE", api + "/staff/j.meyer", null, "" + v2)
                                    .statusCode())
                            .isEqualTo(404);
                    var again = send(
                            client,
                            "POST",
                            api + "/staff",
                            "{\"name\":\"j.meyer\",\"password\":\"Pass-Word-1234\"}",
                            null);
                    assertThat(version(again.body()))
                            .as("added again: no version a client may still hold")
                            .isNotIn(v1, v2);

                    // eight adds of one name at once: one is added, the others are told it exists (no 503)
                    ExecutorService pool = Executors.newFixedThreadPool(8);
                    try {
                        CountDownLatch start = new CountDownLatch(1);
                        List<Future<Integer>> adds = new ArrayList<>();
                        for (int i = 0; i < 8; i++) {
                            adds.add(pool.submit(() -> {
                                start.await();
                                return send(
                                                client,
                                                "POST",
                                                api + "/staff",
                                                "{\"name\":\"race\",\"password\":\"Pass-Word-1234\"}",
                                                null)
                                        .statusCode();
                            }));
                        }
                        start.countDown();
                        List<Integer> statuses = new ArrayList<>();
                        for (Future<Integer> f : adds) {
                            statuses.add(f.get());
                        }
                        assertThat(statuses).containsOnly(201, 409).containsOnlyOnce(201);
                    } finally {
                        pool.shutdownNow();
                    }

                    // a device: kept in mac.format, found in any notation, still a device when disabled
                    var device = send(
                            client,
                            "POST",
                            api + "/staff",
                            "{\"name\":\"AA:BB:CC:DD:EE:01\",\"logsInWith\":\"mac\"}",
                            null);
                    assertThat(device.statusCode()).as(device.body()).isEqualTo(201);
                    assertThat(send(
                                            client,
                                            "PUT",
                                            api + "/staff/aa-bb-cc-dd-ee-01",
                                            "{\"logsInWith\":\"mac\",\"disabled\":\"true\"}",
                                            "" + version(device.body()))
                                    .statusCode())
                            .isEqualTo(200);
                    var disabled = send(client, "GET", api + "/staff/AABB.CCDD.EE01", null, null);
                    assertThat(disabled.body())
                            .contains("\"name\":\"aabbccddee01\"")
                            .contains("\"logsInWith\":\"mac\"")
                            .contains("\"disabled\":true");
                    assertThat(Logins.pap(port, SECRET, "aabbccddee01", "aabbccddee01"))
                            .as("blocked")
                            .isEqualTo(3);
                } finally {
                    http.stop(0);
                }
            }
        }
    }

    private static long version(String body) {
        Matcher m = Pattern.compile("\"version\":(\\d+)").matcher(body);
        assertThat(m.find()).as(body).isTrue();
        return Long.parseLong(m.group(1));
    }

    private static HttpResponse<String> send(HttpClient client, String method, String url, String body, String version)
            throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
                .header("Authorization", "Bearer " + TOKEN)
                .method(
                        method,
                        body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        if (version != null) {
            b.header("If-Match", version);
        }
        return client.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }
}

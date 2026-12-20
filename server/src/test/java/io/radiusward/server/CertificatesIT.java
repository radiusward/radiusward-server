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
import io.radiusward.testing.TestPki;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Certificates in the configuration database (ADR 0076) through {@code /certificates}: checked before stored, the key
 * sealed in PostgreSQL and never returned, read back with what is in them, renewed with {@code If-Match}, deleted.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
class CertificatesIT {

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
    void certificatesAreCheckedStoredSealedReadRenewedAndDeleted() throws Exception {
        TestPki pki = new TestPki(dir, "airport");
        Instant now = Instant.now();
        TestPki.Issued lounge = pki.issue(
                "lounge.airport.example",
                pki.intermediate(),
                TestPki.KeyType.EC,
                true,
                now.minus(1, ChronoUnit.HOURS),
                now.plus(200, ChronoUnit.DAYS));
        String chain = Files.readString(TestPki.writeChain(dir.resolve("lounge.pem"), lounge, pki.intermediate()));
        String key = Files.readString(TestPki.writeKey(dir.resolve("lounge.key"), lounge));
        String caPem = Files.readString(pki.caPem);
        Path keyFile = Files.writeString(
                dir.resolve("key"), java.util.Base64.getEncoder().encodeToString(new byte[32]));
        Map<String, String> settings = new HashMap<>(Map.ofEntries(
                Map.entry("server.id", "1"),
                Map.entry("server.listen.host", "127.0.0.1"),
                Map.entry("server.listen.port", "0"),
                Map.entry("server.aeron.dir", dir.resolve("aeron").toString()),
                Map.entry("cluster.members", "localhost"),
                Map.entry("cluster.base.port", Integer.toString(io.radiusward.testing.Ports.freePortBase(1))),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "local-secret"),
                Map.entry("virtual-server.marina.accounting.port", "0"),
                Map.entry("virtual-server.marina.api.token", MARINA_TOKEN),
                Map.entry("config.sql.url", postgres.url()),
                Map.entry("config.sql.user", postgres.user()),
                Map.entry("config.sql.password", postgres.password()),
                Map.entry("config.sql.poll", "200ms"),
                Map.entry("config.secrets.key-file", keyFile.toString())));
        Config file = Config.of(settings);
        try (ConfigDatabase db = ConfigDatabase.from(file)) {
            Config start = db.atStart(file, Duration.ofSeconds(10), ServerMain::check);
            try (RadiusServer radius = RadiusServer.fromConfig(start, NasRegistry.from(start), AuthPlugins.NONE)) {
                radius.configDatabase(db);
                db.start(radius::reload, 1, radius::portRows);
                ApiTokens tokens = ApiTokens.of("config.api.token", TOKEN, radius.virtualServers());
                com.sun.net.httpserver.HttpServer http =
                        com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
                http.createContext("/certificates", new CertificatesApi(tokens, radius));
                http.start();
                try (HttpClient client = HttpClient.newHttpClient()) {
                    String api = "http://127.0.0.1:" + http.getAddress().getPort() + "/certificates";

                    var check = send(client, TOKEN, "POST", api + "/_check", body("server", chain, key), null);
                    assertThat(check.statusCode()).isEqualTo(200);
                    assertThat(check.body())
                            .as("what was read, before storing")
                            .contains("\"storable\":true")
                            .contains("\"DNS:lounge.airport.example\"")
                            .contains("\"subject\":\"CN=lounge.airport.example\"");

                    var other = pki.issue(
                            "other.airport.example",
                            pki.ca,
                            TestPki.KeyType.EC,
                            true,
                            now.minus(1, ChronoUnit.HOURS),
                            now.plus(200, ChronoUnit.DAYS));
                    String otherKey = Files.readString(TestPki.writeKey(dir.resolve("other.key"), other));
                    var wrongKey =
                            send(client, TOKEN, "POST", api, named("lounge", body("server", chain, otherKey)), null);
                    assertThat(wrongKey.statusCode()).isEqualTo(422);
                    assertThat(wrongKey.body()).contains("is not the key of CN=lounge.airport.example");

                    var created = send(client, TOKEN, "POST", api, named("lounge", body("server", chain, key)), null);
                    assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
                    String version = created.headers().firstValue("ETag").orElseThrow();
                    assertThat(send(client, TOKEN, "POST", api, named("lounge", body("server", chain, key)), null)
                                    .statusCode())
                            .as("the name is taken")
                            .isEqualTo(409);
                    assertThat(send(client, TOKEN, "POST", api, named("airport-devices", body("ca", caPem, null)), null)
                                    .statusCode())
                            .as("a CA, without a key")
                            .isEqualTo(201);

                    try (Connection c = postgres.connect();
                            java.sql.Statement st = c.createStatement();
                            ResultSet rs = st.executeQuery(
                                    "SELECT key FROM radiusward_config.certificate" + " WHERE name = 'lounge'")) {
                        assertThat(rs.next()).isTrue();
                        String stored = new String(rs.getBytes(1), StandardCharsets.ISO_8859_1);
                        assertThat(stored)
                                .as("the key is sealed in the database")
                                .doesNotContain("PRIVATE KEY")
                                .doesNotContain(key.lines().skip(1).findFirst().orElseThrow());
                    }
                    assertThat(SecretSeal.from(file)
                                    .open(ConfigWrites.certificateBinding("lounge"), sealedKey("lounge")))
                            .as("and opens to the key, for that name only")
                            .isEqualTo(key);

                    var list = send(client, TOKEN, "GET", api, null, null);
                    assertThat(list.body())
                            .as("both, with what is in them, never a key")
                            .contains("\"name\":\"airport-devices\",\"kind\":\"ca\"")
                            .contains("\"name\":\"lounge\",\"kind\":\"server\"")
                            .contains("\"sha256\":\"" + CertificateCheck.sha256(lounge.certificate()) + "\"")
                            .doesNotContain("PRIVATE KEY");
                    var pem = send(client, TOKEN, "GET", api + "/lounge/pem", null, null);
                    assertThat(pem.body()).as("the chain, public").isEqualTo(chain);
                    assertThat(send(client, MARINA_TOKEN, "GET", api, null, null)
                                    .body())
                            .as("a virtual server's own token sees none it does not use")
                            .isEqualTo("{\"certificates\":[]}");
                    assertThat(send(client, MARINA_TOKEN, "DELETE", api + "/lounge", null, version)
                                    .statusCode())
                            .isEqualTo(403);

                    TestPki.Issued renewed = pki.issue(
                            "lounge.airport.example",
                            pki.intermediate(),
                            TestPki.KeyType.RSA,
                            true,
                            now.minus(1, ChronoUnit.HOURS),
                            now.plus(300, ChronoUnit.DAYS));
                    String renewedChain = Files.readString(
                            TestPki.writeChain(dir.resolve("renewed.pem"), renewed, pki.intermediate()));
                    String renewedKey = Files.readString(TestPki.writeKey(dir.resolve("renewed.key"), renewed));
                    var stale = send(
                            client, TOKEN, "PUT", api + "/lounge", body(null, renewedChain, renewedKey), "\"999\"");
                    assertThat(stale.statusCode()).as("another version").isEqualTo(412);
                    var replaced =
                            send(client, TOKEN, "PUT", api + "/lounge", body(null, renewedChain, renewedKey), version);
                    assertThat(replaced.statusCode()).as(replaced.body()).isEqualTo(200);
                    assertThat(replaced.body())
                            .contains("\"keyType\":\"RSA\"")
                            .contains(CertificateCheck.sha256(renewed.certificate()));
                    assertThat(send(client, TOKEN, "PUT", api + "/airport-devices", body("server", chain, key), "\"0\"")
                                    .body())
                            .as("a CA stays a CA")
                            .contains("it stays one");

                    String now2 = replaced.headers().firstValue("ETag").orElseThrow();
                    assertThat(send(client, TOKEN, "DELETE", api + "/lounge", null, now2)
                                    .statusCode())
                            .isEqualTo(204);
                    assertThat(send(client, TOKEN, "GET", api + "/lounge", null, null)
                                    .statusCode())
                            .isEqualTo(404);
                } finally {
                    http.stop(0);
                }
            }
        }
    }

    @Test
    void aVirtualServerNamesStoredCertificatesAndShowsTheRenewedOneWithoutARestart() throws Exception {
        TestPki operator = new TestPki(dir, "operator");
        TestPki airport = new TestPki(dir, "airport");
        Instant now = Instant.now();
        TestPki.Issued first = airport.issue(
                "lounge.airport.example",
                airport.ca,
                TestPki.KeyType.EC,
                true,
                now.minus(1, ChronoUnit.HOURS),
                now.plus(200, ChronoUnit.DAYS));
        Path keyFile = Files.writeString(
                dir.resolve("key"), java.util.Base64.getEncoder().encodeToString(new byte[32]));
        Path files = dir.resolve("stored");
        Map<String, String> settings = new HashMap<>(Map.ofEntries(
                Map.entry("server.id", "1"),
                Map.entry("server.listen.host", "127.0.0.1"),
                Map.entry("server.listen.port", "0"),
                Map.entry("server.aeron.dir", dir.resolve("aeron").toString()),
                Map.entry("cluster.members", "localhost"),
                Map.entry("cluster.base.port", Integer.toString(io.radiusward.testing.Ports.freePortBase(1))),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "local-secret"),
                Map.entry("radsec.enabled", "true"),
                Map.entry("radsec.port", "0"),
                Map.entry("radsec.certificate", operator.serverPem.toString()),
                Map.entry("radsec.key", operator.serverKey.toString()),
                Map.entry("radsec.ca", operator.caPem.toString()),
                Map.entry("config.sql.url", postgres.url()),
                Map.entry("config.sql.user", postgres.user()),
                Map.entry("config.sql.password", postgres.password()),
                Map.entry("config.sql.poll", "200ms"),
                Map.entry("config.sql.certificates.dir", files.toString()),
                Map.entry("config.secrets.key-file", keyFile.toString())));
        Config file = Config.of(settings);
        try (ConfigDatabase db = ConfigDatabase.from(file)) {
            Config start = db.atStart(file, Duration.ofSeconds(10), ServerMain::check);
            try (RadiusServer radius = RadiusServer.fromConfig(start, NasRegistry.from(start), AuthPlugins.NONE)) {
                radius.configDatabase(db);
                db.reloadCheck(radius::checkReload);
                db.tls(radius::tlsInUse);
                String report = "{\"virtualServers\":[\"default\"],\"realms\":[{\"name\":\"partner.example\"}]}";
                db.proxy(() -> java.util.Map.of("default", report)); // S13: as a server with a proxy reports it
                db.start(radius::reload, 1, radius::portRows);
                ApiTokens tokens = ApiTokens.of("config.api.token", TOKEN, radius.virtualServers());
                com.sun.net.httpserver.HttpServer http =
                        com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
                http.createContext("/certificates", new CertificatesApi(tokens, radius));
                http.createContext("/virtual-servers", new VirtualServersApi(tokens, radius));
                http.createContext("/proxy", new ProxyApi(tokens, radius));
                http.start();
                try (HttpClient client = HttpClient.newHttpClient()) {
                    String root = "http://127.0.0.1:" + http.getAddress().getPort();
                    String api = root + "/certificates";
                    var stored = send(
                            client,
                            TOKEN,
                            "POST",
                            api,
                            named(
                                    "lounge",
                                    body(
                                            "server",
                                            Files.readString(TestPki.writeChain(dir.resolve("first.pem"), first)),
                                            Files.readString(TestPki.writeKey(dir.resolve("first.key"), first)))),
                            null);
                    assertThat(stored.statusCode()).as(stored.body()).isEqualTo(201);
                    assertThat(send(
                                            client,
                                            TOKEN,
                                            "POST",
                                            api,
                                            named("airport-devices", body("ca", Files.readString(airport.caPem), null)),
                                            null)
                                    .statusCode())
                            .isEqualTo(201);
                    assertThat(Files.getPosixFilePermissions(files.resolve("lounge.key")))
                            .as("the key's file is the server's user's only")
                            .containsExactlyInAnyOrder(
                                    java.nio.file.attribute.PosixFilePermission.OWNER_READ,
                                    java.nio.file.attribute.PosixFilePermission.OWNER_WRITE);

                    var unknown = send(
                            client,
                            TOKEN,
                            "POST",
                            root + "/virtual-servers",
                            "{\"name\": \"pier\", \"settings\": {\"accounting.port\": 0, \"radsec.port\": 0,"
                                    + " \"radsec.certificate\": \"db:missing\", \"radsec.ca\": \"db:airport-devices\"}}",
                            null);
                    assertThat(unknown.statusCode()).as(unknown.body()).isEqualTo(422);
                    assertThat(unknown.body()).contains("no stored certificate missing");
                    var wrongKind = send(
                            client,
                            TOKEN,
                            "POST",
                            root + "/virtual-servers",
                            "{\"name\": \"pier\", \"settings\": {\"accounting.port\": 0, \"radsec.port\": 0,"
                                    + " \"radsec.certificate\": \"db:airport-devices\", \"radsec.ca\":"
                                    + " \"db:airport-devices\"}}",
                            null);
                    assertThat(wrongKind.body()).contains("airport-devices is a CA; a server certificate is needed");

                    var lounge = send(
                            client,
                            TOKEN,
                            "POST",
                            root + "/virtual-servers",
                            "{\"name\": \"lounge\", \"settings\": {\"accounting.port\": 0, \"radsec.port\": 0,"
                                    + " \"radsec.certificate\": \"db:lounge\", \"radsec.ca\": \"db:airport-devices\","
                                    + " \"radsec.reload\": \"200ms\"}}",
                            null);
                    assertThat(lounge.statusCode()).as(lounge.body()).isEqualTo(201);
                    int port = radius.streamPort("lounge", "radsec");
                    assertThat(presented(port, airport))
                            .as("lounge's port shows the stored certificate to a device of its CA")
                            .isEqualTo(CertificateCheck.sha256(first.certificate()));

                    assertThat(send(client, TOKEN, "GET", api + "/airport-devices", null, null)
                                    .body())
                            .as("which settings use it")
                            .contains("\"usedBy\":[{\"virtualServer\":\"lounge\",\"setting\":\"radsec.ca\"}]");
                    String loaded = send(client, TOKEN, "GET", api + "/_loaded", null, null)
                            .body();
                    assertThat(loaded)
                            .as("what this server loaded: lounge's stored certificate and CA, default's files")
                            .contains("\"use\":\"radsec:lounge\",\"family\":\"radsec\",\"virtualServer\":\"lounge\","
                                    + "\"certificate\":\"db:lounge\",\"ca\":\"db:airport-devices\"")
                            .contains("\"use\":\"radsec\",\"family\":\"radsec\",\"virtualServer\":\"default\","
                                    + "\"certificate\":\"" + operator.serverPem + "\"")
                            .contains(CertificateCheck.sha256(first.certificate()));
                    io.radiusward.testing.Await.until(
                            Duration.ofSeconds(10),
                            "server 1's TLS state in the database",
                            () -> tlsRow(1, "radsec:lounge").contains(CertificateCheck.sha256(first.certificate())));
                    try (Connection c = postgres.connect();
                            java.sql.Statement st = c.createStatement()) {
                        st.execute("INSERT INTO radiusward_config.server_tls_state (server_id, use, report, updated_at)"
                                + " VALUES (2, 'radsec:lounge', '{\"use\":\"radsec:lounge\",\"lastError\":\"cannot"
                                + " read\"}', now() - interval '10 minutes')");
                    }
                    String both = send(client, TOKEN, "GET", api + "/_loaded", null, null)
                            .body();
                    assertThat(both)
                            .as("another server's, as it last wrote it, stale")
                            .contains("{\"serverId\":2,\"self\":false,\"stale\":true,")
                            .contains("\"lastError\":\"cannot read\"")
                            .contains("{\"serverId\":1,\"self\":true,\"stale\":false,");

                    io.radiusward.testing.Await.until(
                            Duration.ofSeconds(10),
                            "server 1's proxy report in the database",
                            () -> report.equals(row("SELECT report FROM radiusward_config.server_proxy_state WHERE"
                                    + " server_id = 1 AND proxy = 'default'")));
                    try (Connection c = postgres.connect();
                            java.sql.Statement st = c.createStatement()) {
                        st.execute("INSERT INTO radiusward_config.server_proxy_state (server_id, proxy, report,"
                                + " updated_at) VALUES (2, 'default', '{\"virtualServers\":[\"default\"],\"homes\":"
                                + "[{\"name\":\"rad1\",\"alive\":false}]}', now() - interval '10 minutes')");
                    }
                    String proxy = send(client, TOKEN, "GET", root + "/proxy", null, null)
                            .body();
                    assertThat(proxy)
                            .as("another server's proxies, as it last wrote them, stale: " + proxy)
                            .contains("{\"serverId\":2,\"self\":false,\"stale\":true,")
                            .contains("{\"name\":\"rad1\",\"alive\":false}");

                    var inUse = send(client, TOKEN, "DELETE", api + "/airport-devices", null, "\"2\"");
                    assertThat(inUse.statusCode()).as(inUse.body()).isEqualTo(409);
                    assertThat(inUse.body()).contains("virtual-server.lounge.radsec.ca");

                    TestPki.Issued renewed = airport.issue(
                            "lounge.airport.example",
                            airport.ca,
                            TestPki.KeyType.RSA,
                            true,
                            now.minus(1, ChronoUnit.HOURS),
                            now.plus(300, ChronoUnit.DAYS));
                    var renewal = send(
                            client,
                            TOKEN,
                            "PUT",
                            api + "/lounge",
                            body(
                                    null,
                                    Files.readString(TestPki.writeChain(dir.resolve("renewed.pem"), renewed)),
                                    Files.readString(TestPki.writeKey(dir.resolve("renewed.key"), renewed))),
                            stored.headers().firstValue("ETag").orElseThrow());
                    assertThat(renewal.statusCode()).as(renewal.body()).isEqualTo(200);
                    io.radiusward.testing.Await.until(
                            Duration.ofSeconds(10),
                            "lounge's port shows the renewed certificate",
                            () -> CertificateCheck.sha256(renewed.certificate())
                                    .equals(presentedOrNone(port, airport)));
                    assertThat(radius.streamPort("lounge", "radsec"))
                            .as("the same listener: renewed without a restart")
                            .isEqualTo(port);
                } finally {
                    http.stop(0);
                }
            }
        }
    }

    /** The SHA-256 fingerprint of the certificate RadSec port {@code port} shows a device of {@code pki}'s CA. */
    private static String presented(int port, TestPki pki) throws Exception {
        javax.net.ssl.SSLContext context = TestPki.clientContext(pki.client("ap-1"), pki.ca, "TLSv1.3");
        try (javax.net.ssl.SSLSocket socket =
                (javax.net.ssl.SSLSocket) context.getSocketFactory().createSocket("127.0.0.1", port)) {
            socket.setSoTimeout(5_000);
            socket.startHandshake();
            return CertificateCheck.sha256(
                    (java.security.cert.X509Certificate) socket.getSession().getPeerCertificates()[0]);
        }
    }

    /** The first column of the first row of {@code sql}; empty when none. */
    private static String row(String sql) {
        try (Connection c = postgres.connect();
                java.sql.Statement st = c.createStatement();
                ResultSet rs = st.executeQuery(sql)) {
            return rs.next() ? rs.getString(1) : "";
        } catch (java.sql.SQLException e) {
            return "";
        }
    }

    /** Server {@code serverId}'s TLS report of {@code use} in the database; empty when none. */
    private static String tlsRow(int serverId, String use) {
        try (Connection c = postgres.connect();
                java.sql.PreparedStatement st = c.prepareStatement(
                        "SELECT report FROM" + " radiusward_config.server_tls_state WHERE server_id = ? AND use = ?")) {
            st.setInt(1, serverId);
            st.setString(2, use);
            try (ResultSet rs = st.executeQuery()) {
                return rs.next() ? rs.getString(1) : "";
            }
        } catch (java.sql.SQLException e) {
            return "";
        }
    }

    private static String presentedOrNone(int port, TestPki pki) {
        try {
            return presented(port, pki);
        } catch (Exception e) {
            return "";
        }
    }

    private static byte[] sealedKey(String name) throws Exception {
        try (Connection c = postgres.connect();
                java.sql.PreparedStatement st =
                        c.prepareStatement("SELECT key FROM radiusward_config.certificate WHERE name = ?")) {
            st.setString(1, name);
            try (ResultSet rs = st.executeQuery()) {
                assertThat(rs.next()).isTrue();
                return rs.getBytes(1);
            }
        }
    }

    private static String body(String kind, String pem, String key) {
        StringBuilder b = new StringBuilder("{");
        if (kind != null) {
            b.append("\"kind\":").append(quoted(kind)).append(',');
        }
        b.append("\"pem\":").append(quoted(pem));
        if (key != null) {
            b.append(",\"key\":").append(quoted(key));
        }
        return b.append('}').toString();
    }

    private static String named(String name, String body) {
        return "{\"name\":" + quoted(name) + "," + body.substring(1);
    }

    private static String quoted(String s) {
        return "\""
                + s.replace("\\", "\\\\")
                        .replace("\"", "\\\"")
                        .replace("\n", "\\n")
                        .replace("\r", "\\r") + "\"";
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
}

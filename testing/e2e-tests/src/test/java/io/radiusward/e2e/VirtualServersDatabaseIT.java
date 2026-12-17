/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.client.RadiusClient;
import io.radiusward.client.Response;
import io.radiusward.testing.Await;
import io.radiusward.testing.Postgres;
import io.radiusward.testing.Reports;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Base64;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * Virtual servers from the configuration database (ADR 0074, V6) on separate processes: both RADIUS servers read one
 * PostgreSQL. A virtual server written through one server's API, a catch-all whose secret the API gives once, is
 * applied by that server at once and by the other at its next poll; each answers its NAS on its own port and commits
 * the accounting through the cluster. It survives a restart, which reads it from the database, and a deletion through
 * the API removes it from both. Needs Docker (PostgreSQL): skipped without it, required in CI.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
@Link(
        name = "ADR 0074",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0074-virtual-servers.md")
class VirtualServersDatabaseIT extends E2eTestBase {

    private static final String TOKEN = "an-e2e-config-api-token";
    /** A virtual server's accounting port in a RADIUS server's {@code /state}. */
    private static final Pattern HARBOUR_PORT = Pattern.compile(
            "\"harbour\":\\{\"source\":\"database\",\"host\":\"[^\"]*\",\"accounting\":\\{\"port\":(\\d+)");

    private final HttpClient http = HttpClient.newHttpClient();
    private Postgres postgres;
    private int identifier;

    @Override
    void configure(ProcessCluster cluster) throws Exception {
        postgres = Postgres.start(); // skips without Docker, fails without it in CI
        byte[] key = new byte[32];
        new java.security.SecureRandom().nextBytes(key);
        Path keyFile = Files.writeString(
                dir.resolve("secrets.key"), Base64.getEncoder().encodeToString(key));
        String database = """
                config.sql.url=%s
                config.sql.user=%s
                config.sql.password=%s
                config.sql.poll=500ms
                config.api.token=%s
                config.secrets.key-file=%s
                """.formatted(postgres.url(), postgres.user(), postgres.password(), TOKEN, keyFile);
        cluster.serverConfig("server-a", database);
        cluster.serverConfig("server-b", database);
    }

    @AfterEach
    void stopPostgres() {
        if (postgres != null) {
            postgres.close();
        }
    }

    @Test
    void aVirtualServerWrittenThroughOneServersApiServesOnBothAndSurvivesARestart() throws Exception {
        HttpResponse<String> created = api( // through server-a's API
                "POST",
                "server-a",
                "",
                null,
                "{\"name\":\"harbour\",\"settings\":{\"accounting.port\":\"0\","
                        + "\"catch-all.address\":\"127.0.0.1/32\"}}");
        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        String secret = ProcessCluster.field(created.body(), "secret");
        assertThat(secret).as("the catch-all's secret, shown this once").isNotBlank();
        assertThat(created.body()).contains("\"applied\":true");

        Reports.step("server-a applies it at once, server-b at its next poll", () -> {
            for (String server : new String[] {"server-a", "server-b"}) {
                Await.until(Duration.ofSeconds(10), "harbour on " + server, () -> harbourPort(server) > 0);
            }
        });
        Reports.step("each server answers harbour's NAS on its own port: committed by the cluster", () -> {
            assertThat(account(harbourPort("server-a"), secret, "db-1")).isPresent();
            assertThat(account(harbourPort("server-b"), secret, "db-2")).isPresent();
            assertThat(account(harbourPort("server-a"), "not-the-secret", "db-3"))
                    .as("another secret: no answer")
                    .isEmpty();
        });

        cluster.stop("server-b");
        cluster.start("server-b");
        cluster.awaitReady("server-b");
        Reports.step("server-b reads harbour from the database at its start", () -> {
            Await.until(Duration.ofSeconds(10), "harbour on server-b", () -> harbourPort("server-b") > 0);
            assertThat(account(harbourPort("server-b"), secret, "db-4")).isPresent();
        });

        String version = ProcessCluster.field(
                api("GET", "server-a", "/harbour", null, null).body(), "version");
        HttpResponse<String> deleted = api("DELETE", "server-b", "/harbour", version, null); // through server-b's API
        assertThat(deleted.statusCode()).as(deleted.body()).isEqualTo(204);
        Reports.step("both servers let it go", () -> {
            for (String server : new String[] {"server-a", "server-b"}) {
                Await.until(
                        Duration.ofSeconds(10),
                        "harbour gone from " + server,
                        () -> !cluster.state(server).contains("\"harbour\":"));
            }
        });
    }

    /** harbour's accounting port on {@code server} as its {@code /state} has it; -1 while it has none. */
    private int harbourPort(String server) {
        Matcher m = HARBOUR_PORT.matcher(cluster.state(server));
        return m.find() ? Integer.parseInt(m.group(1)) : -1;
    }

    /** An Accounting-Request Start with Message-Authenticator (a catch-all requires it) signed with {@code secret}. */
    private Optional<Response> account(int port, String secret, String session) throws Exception {
        try (RadiusClient client = RadiusClient.udp("127.0.0.1", port, secret)) {
            return client.send(client.accountingRequest()
                    .messageAuthenticator()
                    .uint32(40, 1)
                    .attribute(44, session)
                    .uint32(55, 1_780_000_000L + ++identifier));
        }
    }

    /** A request to {@code server}'s {@code /virtual-servers<path>} with the API token, and {@code If-Match}. */
    private HttpResponse<String> api(String method, String server, String path, String ifMatch, String body)
            throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(
                        URI.create("http://127.0.0.1:" + cluster.managementPort(server) + "/virtual-servers" + path))
                .header("Authorization", "Bearer " + TOKEN)
                .timeout(Duration.ofSeconds(10))
                .method(
                        method,
                        body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        if (ifMatch != null) {
            b.header("If-Match", "\"" + ifMatch + "\"");
        }
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }
}

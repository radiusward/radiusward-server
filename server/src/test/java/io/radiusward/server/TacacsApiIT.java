/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code GET /tacacs/rules} and {@code POST /tacacs/check} (ADR 0080): the rules a server runs, as written, the TACACS+
 * NAS entries nobody may log in to, and which rule decides a request, with the groups from the stores or given.
 */
class TacacsApiIT {

    private static final String TOKEN = "a-config-token-of-16";
    private static final String MARINA_TOKEN = "marina-own-token-16";

    private static final String RULES = """
            devices lab      local
            devices aps      harbour-*

            commands show-only
                deny    show (running-config|tech-support).*   # secrets in the configuration
                permit  show(\\s+.*)?
                deny    .*

            contractor-1      deny
            nemo              devices=lab      priv-lvl=15  commands=all
            group:helpdesk    devices=aps      priv-lvl=1   commands=show-only  timeout=60
            """;

    @TempDir
    Path dir;

    @Test
    void theRulesAreShownAsWrittenAndACheckSaysWhichRuleDecides() throws Exception {
        Path users = Files.writeString(dir.resolve("users"), "nemo    Cleartext-Password := \"arctangent\"\n");
        Path rules = Files.writeString(dir.resolve("tacacs.rules"), RULES);
        io.radiusward.testing.TestPki pki = new io.radiusward.testing.TestPki(dir, "tacacs-api");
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
                Map.entry("nas.local.tacacs.key", "tacacs-key-0123456789"),
                Map.entry("nas.harbour-ap.address", "10.0.2.1"),
                Map.entry("nas.harbour-ap.secret", "harbour-secret"),
                Map.entry("nas.harbour-ap.tacacs", "true"),
                Map.entry("nas.fw-edge-1.address", "10.0.3.1"),
                Map.entry("nas.fw-edge-1.secret", "edge-secret"),
                Map.entry("nas.fw-edge-1.tacacs.key", "edge-key-0123456789"),
                Map.entry("virtual-server.marina.accounting.port", "0"),
                Map.entry("virtual-server.marina.auth.port", "0"),
                Map.entry("virtual-server.marina.api.token", MARINA_TOKEN),
                Map.entry("virtual-server.marina.tacacs.plain.port", "0"),
                Map.entry("nas.marina-sw.address", "10.0.4.1"),
                Map.entry("nas.marina-sw.secret", "marina-secret"),
                Map.entry("nas.marina-sw.virtual-server", "marina"),
                Map.entry("nas.marina-sw.tacacs.key", "marina-key-0123456789")));
        Config config = Config.of(settings);
        try (RadiusServer radius = RadiusServer.fromConfig(config, NasRegistry.from(config), AuthPlugins.NONE)) {
            ApiTokens tokens = ApiTokens.of("config.api.token", TOKEN, radius.virtualServers());
            com.sun.net.httpserver.HttpServer http =
                    com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            http.createContext("/tacacs/", new TacacsApi(tokens, radius));
            http.start();
            try (HttpClient client = HttpClient.newHttpClient()) {
                String api = "http://127.0.0.1:" + http.getAddress().getPort() + "/tacacs";
                var shown = send(client, TOKEN, "GET", api + "/rules", null);
                assertThat(shown.statusCode()).isEqualTo(200);
                assertThat(shown.body())
                        .as("as written, with the TACACS+ NAS entries each group takes in: " + shown.body())
                        .contains("\"path\":\"" + rules + "\"")
                        .contains("{\"name\":\"lab\",\"line\":1,\"members\":[\"local\"],\"devices\":[\"local\"]}")
                        .contains(
                                "{\"name\":\"aps\",\"line\":2,\"members\":[\"harbour-*\"],\"devices\":[\"harbour-ap\"]}")
                        .contains(
                                "{\"line\":5,\"result\":\"deny\",\"pattern\":\"show (running-config|tech-support).*\","
                                        + "\"note\":\"secrets in the configuration\"}")
                        .contains("{\"line\":9,\"users\":\"contractor-1\",\"devices\":\"*\",\"result\":\"deny\"}")
                        .contains("{\"line\":11,\"users\":\"group:helpdesk\",\"devices\":\"aps\",\"result\":\"permit\","
                                + "\"commands\":\"show-only\",\"priv-lvl\":1,\"timeout\":60}")
                        .contains("{\"name\":\"fw-edge-1\",\"transport\":\"plain\",\"virtualServer\":\"default\","
                                + "\"anyonePermitted\":false}")
                        .contains("{\"name\":\"harbour-ap\",\"transport\":\"tls\",\"virtualServer\":\"default\","
                                + "\"anyonePermitted\":true}")
                        .contains("{\"name\":\"marina-sw\",\"transport\":\"plain\",\"virtualServer\":\"marina\","
                                + "\"anyonePermitted\":false}")
                        .doesNotContain("marina-key")
                        .doesNotContain("edge-key")
                        .doesNotContain("tacacs-key");

                var file = send(client, TOKEN, "GET", api + "/rules/file", null);
                assertThat(file.statusCode()).isEqualTo(200);
                assertThat(file.body()).as("the file as in use, to download").isEqualTo(RULES);
                assertThat(file.headers().firstValue("Content-Type")).hasValue("text/plain; charset=utf-8");
                assertThat(file.headers().firstValue("X-Rules-Sha256"))
                        .hasValue(TacacsRulesFile.sha256(RULES.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
                Files.writeString(rules, RULES + "bob color=red\n");
                Files.setLastModifiedTime(
                        rules, java.nio.file.attribute.FileTime.fromMillis(System.currentTimeMillis() + 10_000));
                io.radiusward.testing.Await.until(java.time.Duration.ofSeconds(10), "the change refused", () -> {
                    try {
                        return send(client, TOKEN, "GET", api + "/rules", null)
                                .body()
                                .contains("\"refused\"");
                    } catch (Exception e) {
                        return false;
                    }
                });
                assertThat(send(client, TOKEN, "GET", api + "/rules/file", null).body())
                        .as("a change that does not parse is refused, and not what runs")
                        .isEqualTo(RULES);
                assertThat(send(client, MARINA_TOKEN, "GET", api + "/rules/file", null)
                                .statusCode())
                        .isEqualTo(403);

                var denied = send(
                        client,
                        TOKEN,
                        "POST",
                        api + "/check",
                        "{\"user\":\"dave\",\"groups\":\"Helpdesk\",\"device\":\"harbour-ap\","
                                + "\"command\":\"show running-config\"}");
                assertThat(denied.statusCode()).isEqualTo(200);
                assertThat(denied.body())
                        .isEqualTo("{\"permitted\":false,\"line\":11,\"reason\":\"denied by show-only of line 11\","
                                + "\"groupsFrom\":\"given\",\"groups\":[\"Helpdesk\"],\"commandSet\":\"show-only\","
                                + "\"pattern\":\"show (running-config|tech-support).*\"}");
                assertThat(send(
                                        client,
                                        TOKEN,
                                        "POST",
                                        api + "/check",
                                        "{\"user\":\"dave\",\"groups\":\"helpdesk\",\"device\":\"harbour-ap\"}")
                                .body())
                        .as("no command: a shell's start, with its privilege and time limit")
                        .contains("\"permitted\":true")
                        .contains("\"priv-lvl\":1,\"timeout\":60");
                assertThat(send(
                                        client,
                                        TOKEN,
                                        "POST",
                                        api + "/check",
                                        "{\"user\":\"nemo\",\"device\":\"local\",\"command\":\"reload\"}")
                                .body())
                        .as("groups from the stores when not given: nemo's rule by name")
                        .contains("\"permitted\":true,\"line\":10")
                        .contains("\"groupsFrom\":\"stores\",\"knownIn\":\"local\",\"groups\":[]");
                assertThat(send(client, TOKEN, "POST", api + "/check", "{\"user\":\"nemo\",\"device\":\"fw-edge-1\"}")
                                .body())
                        .contains("\"permitted\":false,\"line\":0,\"reason\":\"no rule matches\"");

                assertThat(send(
                                        client,
                                        TOKEN,
                                        "POST",
                                        api + "/check",
                                        "{\"user\":\"dave\",\"groups\":\" NetOps , Helpdesk ,\",\"device\":\"harbour-ap\","
                                                + "\"command\":\"show\\t  running-config\"}")
                                .body())
                        .as("groups trimmed and empty ones left out; a command split on tabs and repeated spaces")
                        .contains("\"permitted\":false,\"line\":11")
                        .contains("\"groups\":[\"NetOps\",\"Helpdesk\"]");
                assertThat(send(
                                        client,
                                        TOKEN,
                                        "POST",
                                        api + "/check",
                                        "{\"user\":\"dave\",\"groups\":\"helpdesk\",\"device\":\"harbour-ap\","
                                                + "\"command\":\"show   interfaces\"}")
                                .body())
                        .contains("\"permitted\":true,\"line\":11");
                var array = send(
                        client,
                        TOKEN,
                        "POST",
                        api + "/check",
                        "{\"user\":\"dave\",\"groups\":[\"Helpdesk\"],\"device\":\"harbour-ap\"}");
                assertThat(array.statusCode())
                        .as("a list is one comma-separated string")
                        .isEqualTo(400);
                assertThat(array.body()).contains("comma-separated");
                assertThat(send(client, TOKEN, "GET", api + "/rules", null).body())
                        .as("a pattern's backslash escaped in the JSON")
                        .contains("\"show(\\\\s+.*)?\"");

                var bad = send(client, TOKEN, "POST", api + "/check", "{\"device\":\"nowhere\"}");
                assertThat(bad.statusCode()).isEqualTo(422);
                assertThat(bad.body()).contains("no NAS entry nowhere").contains("\"field\":\"user\"");
                assertThat(send(client, MARINA_TOKEN, "GET", api + "/rules", null)
                                .statusCode())
                        .as("every virtual server's rules: a virtual server's token sees none")
                        .isEqualTo(403);
                assertThat(send(client, TOKEN, "PUT", api + "/rules", "{}").statusCode())
                        .as("read-only: the file is their source")
                        .isEqualTo(405);
                assertThat(send(client, TOKEN, "POST", api + "/rules/file", "{}")
                                .statusCode())
                        .isEqualTo(405);
                assertThat(send(client, TOKEN, "GET", api + "/check", null).statusCode())
                        .as("a check is a POST")
                        .isEqualTo(405);
                assertThat(send(client, TOKEN, "GET", api + "/nothing", null).statusCode())
                        .isEqualTo(404);
            } finally {
                http.stop(0);
            }
        }
    }

    private static HttpResponse<String> send(HttpClient client, String token, String method, String url, String body)
            throws Exception {
        return client.send(
                HttpRequest.newBuilder(URI.create(url))
                        .header("Authorization", "Bearer " + token)
                        .header("Content-Type", "application/json")
                        .method(
                                method,
                                body == null
                                        ? HttpRequest.BodyPublishers.noBody()
                                        : HttpRequest.BodyPublishers.ofString(body))
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }
}

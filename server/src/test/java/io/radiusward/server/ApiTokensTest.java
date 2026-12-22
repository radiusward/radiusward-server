/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import io.radiusward.common.config.Config;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** Whose a request's bearer token is: the API's own, a virtual server's, or nobody's. */
class ApiTokensTest {

    private static final String FULL = "the-full-token-of-the-api";
    private static final String HARBOUR = "harbours-own-api-token";

    private HttpServer http;

    @AfterEach
    void stop() {
        if (http != null) {
            http.stop(0);
        }
    }

    /** Answers each request with the scope its token has: {@code all}, a virtual server's name, or {@code none}. */
    private String scopeOf(ApiTokens tokens, String authorization) throws Exception {
        if (http == null) {
            http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            http.createContext("/", exchange -> {
                ApiTokens.Scope scope = tokens.scope(exchange);
                byte[] body = (scope == null ? "none" : scope.unrestricted() ? "all" : scope.virtualServer())
                        .getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });
            http.start();
        }
        HttpRequest.Builder request = HttpRequest.newBuilder(
                URI.create("http://127.0.0.1:" + http.getAddress().getPort() + "/"));
        if (authorization != null) {
            request.header("Authorization", authorization);
        }
        return HttpClient.newHttpClient()
                .send(request.build(), HttpResponse.BodyHandlers.ofString())
                .body();
    }

    private static ApiTokens tokens() {
        VirtualServers servers = VirtualServers.from(
                Config.of(Map.of(
                        "virtual-server.harbour.accounting.port", "0", "virtual-server.harbour.api.token", HARBOUR)),
                "127.0.0.1",
                0,
                -1);
        return ApiTokens.of("config.api.token", FULL, servers);
    }

    @Test
    void theApisTokenReachesEverythingAndAVirtualServersItself() throws Exception {
        ApiTokens tokens = tokens();
        assertThat(scopeOf(tokens, "Bearer " + FULL)).isEqualTo("all");
        assertThat(scopeOf(tokens, "Bearer " + HARBOUR)).isEqualTo("harbour");
        assertThat(scopeOf(tokens, "Bearer something-else-entirely")).isEqualTo("none");
        assertThat(scopeOf(tokens, null)).isEqualTo("none");
        assertThat(scopeOf(tokens, FULL)).as("not a bearer token").isEqualTo("none");
        assertThat(scopeOf(tokens, "bearer " + FULL))
                .as("the scheme's name in any case")
                .isEqualTo("all");
        assertThat(scopeOf(tokens, "BEARER " + HARBOUR)).isEqualTo("harbour");
        assertThat(scopeOf(tokens, "Bearer  " + FULL + " "))
                .as("spaces around the token")
                .isEqualTo("all");
        assertThat(scopeOf(tokens, "Bearer " + FULL.toUpperCase(java.util.Locale.ROOT)))
                .as("the token itself exactly")
                .isEqualTo("none");
        assertThat(scopeOf(tokens, "Basic " + FULL)).isEqualTo("none");
        assertThat(scopeOf(tokens, "Bearer ")).as("an empty token is nobody's").isEqualTo("none");
    }

    private static VirtualServers harbour(Map<String, String> settings) {
        Map<String, String> all = new java.util.HashMap<>(settings);
        all.put("virtual-server.harbour.accounting.port", "0");
        return VirtualServers.from(Config.of(all), "127.0.0.1", 0, -1);
    }

    /**
     * The tokens are those of the virtual servers in use, read at each request: a reload's take effect at once, a
     * removed virtual server's token reaches nothing, a replaced one stops at once (ADR 0074, V4c amended).
     */
    @Test
    void theTokensFollowTheVirtualServersInUse() throws Exception {
        java.util.concurrent.atomic.AtomicReference<VirtualServers> now =
                new java.util.concurrent.atomic.AtomicReference<>(
                        harbour(Map.of("virtual-server.harbour.api.token", HARBOUR)));
        ApiTokens tokens = ApiTokens.of("config.api.token", FULL, now::get);
        assertThat(scopeOf(tokens, "Bearer " + HARBOUR)).isEqualTo("harbour");

        now.set(VirtualServers.only("127.0.0.1", 0, 0)); // a reload removed it
        assertThat(scopeOf(tokens, "Bearer " + HARBOUR)).isEqualTo("none");
        assertThat(scopeOf(tokens, "Bearer " + FULL))
                .as("the API's own is not a virtual server's")
                .isEqualTo("all");

        now.set(harbour(Map.of())); // back, without a token of its own
        assertThat(scopeOf(tokens, "Bearer " + HARBOUR)).isEqualTo("none");

        String rotated = "a-new-harbour-token-0123";
        now.set(harbour(Map.of("virtual-server.harbour.api.token", rotated)));
        assertThat(scopeOf(tokens, "Bearer " + rotated)).as("a new one at once").isEqualTo("harbour");
        assertThat(scopeOf(tokens, "Bearer " + HARBOUR))
                .as("the old one, without an overlap")
                .isEqualTo("none");
    }

    @Test
    void aRotatedTokenIsAcceptedUntilItsOverlapEnds() throws Exception {
        String rotated = "a-new-harbour-token-0123";
        java.util.concurrent.atomic.AtomicReference<VirtualServers> now =
                new java.util.concurrent.atomic.AtomicReference<>(harbour(Map.of(
                        "virtual-server.harbour.api.token", rotated,
                        "virtual-server.harbour.api.token.previous", HARBOUR,
                        "virtual-server.harbour.api.token.previous.until",
                                java.time.Instant.now().plusSeconds(3600).toString())));
        ApiTokens tokens = ApiTokens.of("config.api.token", FULL, now::get); // one list: the helper keeps its first
        assertThat(scopeOf(tokens, "Bearer " + rotated)).isEqualTo("harbour");
        assertThat(scopeOf(tokens, "Bearer " + HARBOUR))
                .as("the previous one, in its overlap")
                .isEqualTo("harbour");
        now.set(harbour(Map.of(
                "virtual-server.harbour.api.token", rotated,
                "virtual-server.harbour.api.token.previous", HARBOUR,
                "virtual-server.harbour.api.token.previous.until",
                        java.time.Instant.now().minusSeconds(1).toString())));
        assertThat(scopeOf(tokens, "Bearer " + HARBOUR)).as("its overlap over").isEqualTo("none");
        assertThat(scopeOf(tokens, "Bearer " + rotated)).isEqualTo("harbour");
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> harbour(Map.of(
                        "virtual-server.harbour.api.token", rotated,
                        "virtual-server.harbour.api.token.previous", HARBOUR,
                        "virtual-server.harbour.api.token.previous.until", "tomorrow")))
                .hasMessageContaining("api.token.previous.until");
    }
}

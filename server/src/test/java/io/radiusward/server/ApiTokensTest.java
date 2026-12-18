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
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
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

    /**
     * A virtual server's token is a file setting read at start. Once a reload has removed the virtual server the
     * token reaches nothing: not a virtual server created anew with that name from the configuration database.
     */
    @Test
    void aRemovedVirtualServersTokenReachesNothing() throws Exception {
        Set<String> ofTheFile = ConcurrentHashMap.newKeySet();
        ofTheFile.add("harbour");
        ApiTokens tokens = tokens().validWhile(ofTheFile::contains);
        assertThat(scopeOf(tokens, "Bearer " + HARBOUR)).isEqualTo("harbour");

        ofTheFile.remove("harbour"); // a reload removed it, or it is the database's now
        assertThat(scopeOf(tokens, "Bearer " + HARBOUR)).isEqualTo("none");
        assertThat(scopeOf(tokens, "Bearer " + FULL))
                .as("the API's own is not a virtual server's")
                .isEqualTo("all");

        ofTheFile.add("harbour"); // back in the file
        assertThat(scopeOf(tokens, "Bearer " + HARBOUR)).isEqualTo("harbour");
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import io.radiusward.common.config.ConfigException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;

/**
 * The bearer tokens of one management API (ADR 0074, V4c): its own token, which reaches everything, and each virtual
 * server's {@code virtual-server.<name>.api.token}, which reaches that virtual server only. Compared in constant time;
 * every token is checked, so the time does not tell which one nearly matched.
 */
final class ApiTokens {

    /** Who a request is from: everything ({@code virtualServer} {@code null}) or one virtual server. */
    record Scope(String virtualServer) {

        static final Scope ALL = new Scope(null);

        /** Whether it reaches every virtual server: one of the APIs' own tokens. */
        boolean unrestricted() {
            return virtualServer == null;
        }

        /** Whether it may act on virtual server {@code name}. */
        boolean reaches(String name) {
            return unrestricted() || virtualServer.equals(name);
        }
    }

    private final byte[] full;
    /** The virtual servers in use: their own tokens, read at each request, so a reload changes them at once. */
    private final java.util.function.Supplier<VirtualServers> servers;

    private ApiTokens(byte[] full, java.util.function.Supplier<VirtualServers> servers) {
        this.full = full;
        this.servers = servers;
    }

    /**
     * @param fullKey the key of the API's own token, for errors ({@code coa.api.token})
     * @param fullToken its value, empty when not set
     */
    static ApiTokens of(String fullKey, String fullToken, VirtualServers servers) {
        return of(fullKey, fullToken, () -> servers);
    }

    /**
     * As above, with the virtual servers as they are now: a reload's tokens (the file's, and a stored virtual server's
     * sealed one, ADR 0074 V4c amended) reach their virtual server at once, a removed one's reach nothing.
     */
    static ApiTokens of(String fullKey, String fullToken, java.util.function.Supplier<VirtualServers> servers) {
        byte[] full = null;
        if (!fullToken.isBlank()) {
            if (fullToken.trim().length() < 16) {
                throw new ConfigException(fullKey + ": at least 16 characters");
            }
            full = bearer(fullToken.trim());
        }
        VirtualServers now = servers.get();
        for (Map.Entry<String, String> e : now.apiTokens().entrySet()) {
            if (full != null && MessageDigest.isEqual(full, bearer(e.getValue()))) {
                throw new ConfigException("virtual-server." + e.getKey() + ".api.token: the same as " + fullKey
                        + ", which reaches every virtual server; give it a token of its own");
            }
        }
        return new ApiTokens(full, servers);
    }

    /** One token that reaches everything, as the APIs had before virtual servers; its length is checked by its setting. */
    static ApiTokens single(String token) {
        return new ApiTokens(bearer(token), () -> VirtualServers.only("127.0.0.1", 0, 0));
    }

    private static byte[] bearer(String token) {
        return token.getBytes(StandardCharsets.UTF_8);
    }

    private static final String SCHEME = "Bearer ";

    /**
     * The token of an {@code Authorization: Bearer <token>} header; nothing for any other. The scheme's name is
     * matched in any case (RFC 9110 §11.1), the token exactly.
     */
    private static byte[] given(String header) {
        if (header == null || !header.regionMatches(true, 0, SCHEME, 0, SCHEME.length())) {
            return new byte[0];
        }
        return header.substring(SCHEME.length()).trim().getBytes(StandardCharsets.UTF_8);
    }

    /** Whether any token is set: without one the API is not offered. */
    boolean any() {
        return full != null || !servers.get().apiTokens().isEmpty();
    }

    /** The scope of a request's bearer token; {@code null} when it has none of these. */
    Scope scope(HttpExchange exchange) {
        byte[] given = given(exchange.getRequestHeaders().getFirst("Authorization"));
        Scope found = null;
        if (full != null && MessageDigest.isEqual(given, full)) {
            found = Scope.ALL;
        }
        if (found != null) {
            return found;
        }
        VirtualServers now = servers.get();
        for (Map.Entry<String, String> e : now.apiTokens().entrySet()) {
            if (MessageDigest.isEqual(given, bearer(e.getValue()))) {
                found = new Scope(e.getKey());
            }
        }
        java.time.Instant time = java.time.Instant.now();
        for (Map.Entry<String, VirtualServers.PreviousToken> e :
                now.previousApiTokens().entrySet()) {
            if (e.getValue().until().isAfter(time)
                    && MessageDigest.isEqual(given, bearer(e.getValue().token()))) {
                found = new Scope(e.getKey()); // a rotation's previous token, for its overlap
            }
        }
        return found;
    }
}

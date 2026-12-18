/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import io.radiusward.common.config.ConfigException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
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
    private final Map<String, byte[]> scoped;
    /** Whether a virtual server's own token still stands for it ({@link #validWhile}); always, until told. */
    private volatile java.util.function.Predicate<String> stillItsOwn = name -> true;

    private ApiTokens(byte[] full, Map<String, byte[]> scoped) {
        this.full = full;
        this.scoped = scoped;
    }

    /**
     * @param fullKey the key of the API's own token, for errors ({@code coa.api.token})
     * @param fullToken its value, empty when not set
     */
    static ApiTokens of(String fullKey, String fullToken, VirtualServers servers) {
        byte[] full = null;
        if (!fullToken.isBlank()) {
            if (fullToken.trim().length() < 16) {
                throw new ConfigException(fullKey + ": at least 16 characters");
            }
            full = bearer(fullToken.trim());
        }
        Map<String, byte[]> scoped = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : servers.apiTokens().entrySet()) {
            if (full != null && MessageDigest.isEqual(full, bearer(e.getValue()))) {
                throw new ConfigException("virtual-server." + e.getKey() + ".api.token: the same as " + fullKey
                        + ", which reaches every virtual server; give it a token of its own");
            }
            scoped.put(e.getKey(), bearer(e.getValue()));
        }
        return new ApiTokens(full, Map.copyOf(scoped));
    }

    /** One token that reaches everything, as the APIs had before virtual servers; its length is checked by its setting. */
    static ApiTokens single(String token) {
        return new ApiTokens(bearer(token), Map.of());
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

    /**
     * A virtual server's own token comes from the file and is read at start. It reaches the virtual server only
     * while {@code stillItsOwn} says the name is still that one: once a reload has removed it, the token reaches
     * nothing, also when a virtual server of that name is created anew from the configuration database.
     */
    ApiTokens validWhile(java.util.function.Predicate<String> stillItsOwn) {
        this.stillItsOwn = stillItsOwn;
        return this;
    }

    /** Whether any token is set: without one the API is not offered. */
    boolean any() {
        return full != null || !scoped.isEmpty();
    }

    /** The scope of a request's bearer token; {@code null} when it has none of these. */
    Scope scope(HttpExchange exchange) {
        byte[] given = given(exchange.getRequestHeaders().getFirst("Authorization"));
        Scope found = null;
        if (full != null && MessageDigest.isEqual(given, full)) {
            found = Scope.ALL;
        }
        for (Map.Entry<String, byte[]> e : scoped.entrySet()) {
            if (MessageDigest.isEqual(given, e.getValue()) && found == null && stillItsOwn.test(e.getKey())) {
                found = new Scope(e.getKey());
            }
        }
        return found;
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import io.radiusward.common.config.ConfigException;
import java.io.IOException;

/**
 * {@code GET /virtual-servers} and {@code GET /virtual-servers/{name}} on the management port (ADR 0074), with
 * {@code Authorization: Bearer <config.api.token>}: every virtual server of this RADIUS server with its ports, their
 * state and its NAS entries (names and addresses, never a secret). Read-only in V1; virtual servers come from the
 * configuration file.
 */
final class VirtualServersApi implements HttpHandler {

    private static final String PATH = "/virtual-servers";

    private final ApiTokens tokens;
    private final RadiusServer server;

    VirtualServersApi(String token, RadiusServer server) {
        this(ApiTokens.single(checked(token)), server);
    }

    private static String checked(String token) {
        if (token.length() < 16) {
            throw new ConfigException("config.api.token: at least 16 characters");
        }
        return token;
    }

    /** With {@code config.api.token} and each virtual server's own, which sees only itself (ADR 0074, V4c). */
    VirtualServersApi(ApiTokens tokens, RadiusServer server) {
        this.tokens = tokens;
        this.server = server;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        ApiTokens.Scope scope = tokens.scope(exchange);
        if (scope == null) {
            HttpJson.respond(exchange, 401, "{\"error\":\"missing or wrong bearer token\"}");
            return;
        }
        if (!exchange.getRequestMethod().equals("GET")) {
            HttpJson.respond(
                    exchange,
                    405,
                    "{\"error\":\"GET expected; virtual servers come from the configuration" + " file for now\"}");
            return;
        }
        String path = exchange.getRequestURI().getPath();
        if (path.equals(PATH) || path.equals(PATH + "/")) {
            StringBuilder json = new StringBuilder("{\"virtualServers\":[");
            boolean first = true;
            for (VirtualServers.VirtualServer v : server.virtualServers().all()) {
                if (!scope.reaches(v.name())) {
                    continue; // a virtual server's token sees itself only
                }
                json.append(first ? "" : ",");
                first = false;
                write(json, v);
            }
            HttpJson.respond(exchange, 200, json.append("]}").toString());
            return;
        }
        String name = path.startsWith(PATH + "/") ? path.substring(PATH.length() + 1) : "";
        VirtualServers.VirtualServer v = server.virtualServers().named(name);
        if (v == null || !scope.reaches(v.name())) { // another's is as unknown as none
            HttpJson.respond(exchange, 404, "{\"error\":\"no such virtual server\"}");
            return;
        }
        StringBuilder json = new StringBuilder();
        write(json, v);
        HttpJson.respond(exchange, 200, json.toString());
    }

    /** One virtual server: name, source, ports with their state and requests, its NAS entries. */
    private void write(StringBuilder json, VirtualServers.VirtualServer v) {
        VirtualServerStats stats = server.virtualServerStats();
        json.append("{\"name\":")
                .append(HttpJson.quote(v.name()))
                .append(",\"source\":\"file\",\"host\":")
                .append(HttpJson.quote(v.host()))
                .append(",\"ports\":[");
        port(json, "accounting", server.accountingPort(v.name()), stats.accounting(v.index()));
        if (v.authPort() >= 0) {
            json.append(',');
            port(json, "auth", server.authPort(v.name()), stats.access(v.index()));
        }
        RadiusServer.Authentication auth = server.authentication(v.index());
        json.append("],\"authentication\":{\"settings\":\"")
                .append(auth.own() ? "own" : "default")
                .append("\",\"stores\":[");
        for (int i = 0; i < auth.stores().size(); i++) {
            json.append(i == 0 ? "" : ",").append(HttpJson.quote(auth.stores().get(i)));
        }
        RadiusServer.Proxying proxying = server.proxying(v.index());
        json.append("]},\"proxy\":{\"settings\":\"").append(proxying.settings()).append("\",\"realms\":[");
        for (int i = 0; i < proxying.realms().size(); i++) {
            json.append(i == 0 ? "" : ",")
                    .append(HttpJson.quote(proxying.realms().get(i)));
        }
        json.append("]},\"unknownNas\":").append(stats.unknownNas(v.index())).append(",\"nas\":[");
        boolean first = true;
        for (NasClient c : server.registry().clients()) {
            if (server.registry().virtualServerOf(c) != v.index()) {
                continue;
            }
            json.append(first ? "" : ",").append("{\"name\":").append(HttpJson.quote(c.name()));
            NasClient.PreviousSecret p = c.previous();
            if (p != null) { // a rotation: until when the old secret works, and who still uses it (V2c)
                json.append(",\"previousSecret\":{\"until\":")
                        .append(HttpJson.quote(
                                java.time.Instant.ofEpochMilli(p.untilMillis()).toString()))
                        .append(",\"accepted\":")
                        .append(p.accepted(System.currentTimeMillis()))
                        .append(",\"withPrevious\":")
                        .append(p.withPrevious())
                        .append(",\"withCurrent\":")
                        .append(p.withCurrent())
                        .append('}');
            }
            json.append('}');
            first = false;
        }
        json.append("]}");
    }

    private static void port(StringBuilder json, String socket, int port, long requests) {
        json.append("{\"socket\":\"")
                .append(socket)
                .append("\",\"transport\":\"udp\",\"port\":")
                .append(port)
                .append(",\"state\":\"")
                .append(port >= 0 ? "listening" : "starting")
                .append("\",\"requests\":")
                .append(requests)
                .append('}');
    }
}

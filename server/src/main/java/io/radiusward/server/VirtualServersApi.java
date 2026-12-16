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
        String path = exchange.getRequestURI().getPath();
        java.util.regex.Matcher close = java.util.regex.Pattern.compile(PATH + "/([a-z0-9-]+)/ports/(\\d{1,5})/close")
                .matcher(path);
        if (exchange.getRequestMethod().equals("POST") && close.matches()) { // V5a: a moved-away port
            String name = close.group(1);
            if (!scope.reaches(name) || !server.closePort(name, Integer.parseInt(close.group(2)))) {
                HttpJson.respond(exchange, 404, "{\"error\":\"no such virtual server\"}");
                return;
            }
            HttpJson.respond(exchange, 202, "{\"closing\":" + Integer.parseInt(close.group(2)) + "}");
            return;
        }
        if (!exchange.getRequestMethod().equals("GET")) {
            HttpJson.respond(
                    exchange,
                    405,
                    "{\"error\":\"GET expected; virtual servers come from the configuration" + " file for now\"}");
            return;
        }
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
                .append(",\"source\":\"")
                .append(server.source(v.name())) // file or database (V6a)
                .append("\",\"host\":")
                .append(HttpJson.quote(v.host()))
                .append(",\"ports\":[");
        port(json, "accounting", server.accountingPort(v.name()), stats.accounting(v.index()));
        others(json, "accounting", server.ports("accounting"), v.index());
        if (v.authPort() >= 0) {
            json.append(',');
            port(json, "auth", server.authPort(v.name()), stats.access(v.index()));
            others(json, "auth", server.ports("auth"), v.index());
        }
        if (v.radsecPort() >= 0) { // V5b: RadSec carries both kinds
            stream(json, "radsec", "tls", server.streamPort(v.name(), "radsec"));
        }
        if (v.dtlsPort() >= 0) { // V5c: DTLS carries both kinds
            stream(json, "dtls", "dtls", server.streamPort(v.name(), "dtls"));
        }
        if (v.tacacsTlsPort() >= 0) { // V5d
            stream(json, "tacacs", "tls", server.streamPort(v.name(), "tacacs-tls"));
        }
        if (v.tacacsPlainPort() >= 0) {
            stream(json, "tacacs", "tcp", server.streamPort(v.name(), "tacacs-plain"));
        }
        if (v.tcpAuthPort() >= 0) {
            stream(json, "auth", "tcp", server.streamPort(v.name(), "tcp-auth"));
            stream(json, "accounting", "tcp", server.streamPort(v.name(), "tcp-accounting"));
        }
        RadiusServer.Authentication auth = server.authentication(v.index());
        json.append(']');
        java.util.List<String> notExposed = server.notExposed(v); // V5e: listening, missing from the Service
        if (!notExposed.isEmpty()) {
            json.append(",\"notExposed\":[");
            for (int i = 0; i < notExposed.size(); i++) {
                json.append(i == 0 ? "" : ",").append(HttpJson.quote(notExposed.get(i)));
            }
            json.append(']');
        }
        json.append(",\"authentication\":{\"settings\":\"")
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

    /** A virtual server's draining and failed sockets (V5a), after the one it listens on. */
    private static void others(
            StringBuilder json, String socket, java.util.List<VirtualServerSockets.Port> ports, int index) {
        for (VirtualServerSockets.Port p : ports) {
            if (p.virtualServer() != index || p.state() == VirtualServerSockets.State.LISTENING) {
                continue;
            }
            json.append(",{\"socket\":\"")
                    .append(socket)
                    .append("\",\"transport\":\"udp\",\"port\":")
                    .append(p.port())
                    .append(",\"state\":\"")
                    .append(p.state().name().toLowerCase(java.util.Locale.ROOT))
                    .append('"');
            if (p.error() != null) {
                json.append(",\"error\":").append(HttpJson.quote(p.error()));
            }
            json.append('}');
        }
    }

    /** A RadSec or plain TCP listener (V5b); its requests are counted with the UDP socket of their kind. */
    private static void stream(StringBuilder json, String socket, String transport, int port) {
        json.append(",{\"socket\":\"")
                .append(socket)
                .append("\",\"transport\":\"")
                .append(transport)
                .append("\",\"port\":")
                .append(port)
                .append(",\"state\":\"")
                .append(port >= 0 ? "listening" : "starting")
                .append("\"}");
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

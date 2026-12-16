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
 * {@code /virtual-servers} on the management port (ADR 0074), with {@code Authorization: Bearer <config.api.token>}:
 * every virtual server of this RADIUS server with its ports, their state and its NAS entries (names and addresses,
 * never a secret). With the configuration database (V6c) also the writes: create, replace with {@code If-Match},
 * delete, the catch-all secret's rotation, and what a deletion would stop; a virtual server's own token reads only.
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

    /**
     * The management server answers on one thread; this API may wait on the configuration database, so it answers on
     * its own, and /health and /ready never wait behind it.
     */
    private static final java.util.concurrent.ExecutorService OWN =
            java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r, "virtual-servers-api");
                t.setDaemon(true);
                return t;
            });

    @Override
    public void handle(HttpExchange exchange) {
        OWN.execute(() -> {
            try {
                answer(exchange);
            } catch (IOException | RuntimeException e) {
                exchange.close(); // the client sees the connection end; nothing half-written stays open
            }
        });
    }

    private void answer(HttpExchange exchange) throws IOException {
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
            if (!scope.unrestricted() && scope.reaches(name)) {
                HttpJson.respond(exchange, 403, "{\"error\":\"a virtual server's own token reads only\"}");
                return;
            }
            if (!scope.reaches(name) || !server.closePort(name, Integer.parseInt(close.group(2)))) {
                HttpJson.respond(exchange, 404, "{\"error\":\"no such virtual server\"}");
                return;
            }
            HttpJson.respond(exchange, 202, "{\"closing\":" + Integer.parseInt(close.group(2)) + "}");
            return;
        }
        if (!exchange.getRequestMethod().equals("GET")
                || path.endsWith("/impact")) { // V6c: writes, and what a deletion would stop
            writes(exchange, scope, path);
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
        ConfigDatabase stored = server.configDatabase();
        if (v == null && stored != null && scope.reaches(name) && stored.row(name) != null) {
            refusedRow(exchange, stored, name); // stored but never applied: still to be read, fixed or deleted
            return;
        }
        if (v == null || !scope.reaches(v.name())) { // another's is as unknown as none
            HttpJson.respond(exchange, 404, "{\"error\":\"no such virtual server\"}");
            return;
        }
        StringBuilder json = new StringBuilder();
        write(json, v);
        ConfigDatabase database = server.configDatabase();
        ConfigDatabase.Row row =
                database == null || !server.source(name).equals("database") ? null : database.row(name);
        if (row != null) { // V6c/V6d: what the API changes, and every server's ports
            json.setLength(json.length() - 1);
            json.append(",\"version\":")
                    .append(row.version())
                    .append(",\"settings\":")
                    .append(ConfigDatabase.Jdbc.json(redacted(row.settings())));
            if (row.secret() != null) {
                json.append(",\"catchAll\":{\"entry\":")
                        .append(HttpJson.quote(ConfigDatabase.catchAllEntry(name)))
                        .append(",\"previousUntil\":")
                        .append(HttpJson.quote(
                                row.previousUntil() == null
                                        ? null
                                        : row.previousUntil().toString()))
                        .append('}');
            }
            servers(json, database, name);
            json.append('}');
            exchange.getResponseHeaders().set("ETag", "\"" + row.version() + "\"");
        }
        HttpJson.respond(exchange, 200, json.toString());
    }

    /**
     * Settings as shown: a value whose key names a secret ({@code password}, {@code secret}, {@code token}, {@code key})
     * is never shown unless it only names where it comes from ({@code ${env:...}}).
     */
    static java.util.Map<String, String> redacted(java.util.Map<String, String> settings) {
        java.util.Map<String, String> out = new java.util.TreeMap<>();
        settings.forEach((k, v) -> {
            String last = k.substring(k.lastIndexOf('.') + 1).toLowerCase(java.util.Locale.ROOT);
            boolean secret =
                    last.contains("password") || last.contains("secret") || last.equals("token") || last.equals("key");
            out.put(k, secret && !v.trim().startsWith("${") ? "(hidden)" : v);
        });
        return out;
    }

    /** A row of the database that this server has not applied: its version, settings and why. */
    private static void refusedRow(HttpExchange exchange, ConfigDatabase database, String name) throws IOException {
        ConfigDatabase.Row row = database.row(name);
        String why = database.refusal(name);
        exchange.getResponseHeaders().set("ETag", "\"" + row.version() + "\"");
        HttpJson.respond(
                exchange,
                200,
                "{\"name\":" + HttpJson.quote(name) + ",\"source\":\"database\",\"version\":" + row.version()
                        + ",\"settings\":" + ConfigDatabase.Jdbc.json(redacted(row.settings())) + ",\"applied\":false"
                        + ",\"refused\":" + HttpJson.quote(why) + "}");
    }

    /** Every server's ports of {@code name} from {@code server_port_state} (V6d); {@code stale}: not reported lately. */
    private static void servers(StringBuilder json, ConfigDatabase database, String name) {
        java.util.List<ConfigDatabase.PortRow> rows;
        try {
            rows = database.ports(name);
        } catch (java.sql.SQLException e) {
            json.append(",\"servers\":null,\"serversError\":").append(HttpJson.quote(ConfigDatabase.UNREADABLE));
            return;
        }
        json.append(",\"servers\":[");
        for (int i = 0; i < rows.size(); i++) {
            ConfigDatabase.PortRow p = rows.get(i);
            json.append(i == 0 ? "" : ",")
                    .append("{\"server\":")
                    .append(p.serverId())
                    .append(",\"transport\":")
                    .append(HttpJson.quote(p.transport()))
                    .append(",\"address\":")
                    .append(HttpJson.quote(p.address()))
                    .append(",\"port\":")
                    .append(p.port())
                    .append(",\"state\":")
                    .append(HttpJson.quote(p.state()));
            if (p.error() != null) {
                json.append(",\"error\":").append(HttpJson.quote(p.error()));
            }
            if (p.requestsPerMinute() != null) {
                json.append(",\"requestsPerMinute\":").append(p.requestsPerMinute());
            }
            if (p.exposed() != null) {
                json.append(",\"exposed\":").append(p.exposed());
            }
            json.append(",\"updatedAt\":")
                    .append(HttpJson.quote(p.updatedAt().toString()))
                    .append(",\"stale\":")
                    .append(p.stale()) // by the database's clock
                    .append('}');
        }
        json.append(']');
    }

    private static final java.util.regex.Pattern ONE = java.util.regex.Pattern.compile(PATH + "/([a-z0-9-]+)");
    private static final java.util.regex.Pattern SECRET =
            java.util.regex.Pattern.compile(PATH + "/([a-z0-9-]+)/secret/(rotate|end-overlap)");
    private static final java.util.regex.Pattern IMPACT =
            java.util.regex.Pattern.compile(PATH + "/([a-z0-9-]+)/impact");

    /** The writes of V6c; a virtual server's own token reads only. */
    private void writes(HttpExchange exchange, ApiTokens.Scope scope, String path) throws IOException {
        String method = exchange.getRequestMethod();
        java.util.regex.Matcher impact = IMPACT.matcher(path);
        if (method.equals("GET") && impact.matches()) {
            impact(exchange, scope, impact.group(1));
            return;
        }
        if (!scope.unrestricted()) {
            HttpJson.respond(exchange, 403, "{\"error\":\"a virtual server's own token reads only\"}");
            return;
        }
        ConfigDatabase database = server.configDatabase();
        if (database == null) {
            HttpJson.respond(
                    exchange,
                    409,
                    "{\"error\":\"no configuration database (config.sql.url): virtual servers"
                            + " come from the configuration file\"}");
            return;
        }
        String by = "config.api.token";
        java.util.regex.Matcher one = ONE.matcher(path);
        java.util.regex.Matcher secret = SECRET.matcher(path);
        try {
            if (method.equals("POST") && (path.equals(PATH) || path.equals(PATH + "/"))) {
                java.util.Map<String, Object> body = body(exchange);
                Object name = body.get("name");
                if (!(name instanceof String n)) {
                    throw new ConfigDatabase.Refused(
                            422, java.util.List.of(new ConfigDatabase.Problem("name", "a string, required")));
                }
                ConfigDatabase.Written w = database.create(n, settings(body), by);
                written(exchange, 201, n, w);
            } else if (method.equals("PUT") && one.matches()) {
                Long expected = ifMatch(exchange);
                if (expected == null) {
                    return;
                }
                ConfigDatabase.Written w = database.replace(one.group(1), settings(body(exchange)), expected, by);
                written(exchange, 200, one.group(1), w);
            } else if (method.equals("DELETE") && one.matches()) {
                Long expected = ifMatch(exchange);
                if (expected == null) {
                    return;
                }
                database.delete(one.group(1), expected, by);
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
            } else if (method.equals("POST")
                    && secret.matches()
                    && secret.group(2).equals("rotate")) {
                java.util.Map<String, Object> body = body(exchange);
                java.time.Duration overlap;
                try {
                    overlap = io.radiusward.common.config.Config.of(
                                    java.util.Map.of("overlap", String.valueOf(body.getOrDefault("overlap", "24h"))))
                            .duration("overlap", java.time.Duration.ofHours(24));
                } catch (ConfigException e) {
                    throw new ConfigDatabase.Refused(
                            422, java.util.List.of(new ConfigDatabase.Problem("overlap", "a duration, e.g. 24h")));
                }
                ConfigDatabase.Written w = database.rotate(secret.group(1), overlap, by);
                written(exchange, 200, secret.group(1), w);
            } else if (method.equals("POST") && secret.matches()) {
                database.endOverlap(secret.group(1), by);
                HttpJson.respond(exchange, 200, "{\"name\":" + HttpJson.quote(secret.group(1)) + ",\"previous\":null}");
            } else {
                HttpJson.respond(exchange, 405, "{\"error\":\"not a request of /virtual-servers\"}");
            }
        } catch (ConfigDatabase.Refused e) {
            refused(exchange, e);
        }
    }

    /** The version {@code If-Match} names, as {@code GET} gave it; {@code null} after answering 428 without one. */
    private static Long ifMatch(HttpExchange exchange) throws IOException {
        String match = exchange.getRequestHeaders().getFirst("If-Match");
        String version = match == null ? "" : match.replace("\"", "").trim();
        if (!version.matches("\\d{1,18}")) {
            HttpJson.respond(exchange, 428, "{\"error\":\"If-Match: <version> required, as GET returned it\"}");
            return null;
        }
        return Long.parseLong(version);
    }

    private static void written(HttpExchange exchange, int status, String name, ConfigDatabase.Written w)
            throws IOException {
        StringBuilder json = new StringBuilder("{\"name\":")
                .append(HttpJson.quote(name))
                .append(",\"version\":")
                .append(w.version());
        if (w.secret() != null) { // shown this once: the database has it sealed, nothing logs it
            json.append(",\"secret\":").append(HttpJson.quote(w.secret()));
        }
        if (w.previousUntil() != null) {
            json.append(",\"previousUntil\":")
                    .append(HttpJson.quote(w.previousUntil().toString()));
        }
        json.append(",\"applied\":").append(w.refusal() == null); // stored either way; this server's verdict
        if (w.refusal() != null) {
            json.append(",\"refused\":").append(HttpJson.quote(w.refusal()));
        }
        exchange.getResponseHeaders().set("ETag", "\"" + w.version() + "\"");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        HttpJson.respond(exchange, status, json.append('}').toString());
    }

    private static void refused(HttpExchange exchange, ConfigDatabase.Refused e) throws IOException {
        if (e.status != 422) {
            HttpJson.respond(exchange, e.status, "{\"error\":" + HttpJson.quote(e.getMessage()) + "}");
            return;
        }
        StringBuilder json = new StringBuilder("[");
        for (int i = 0; i < e.problems.size(); i++) {
            ConfigDatabase.Problem p = e.problems.get(i);
            json.append(i == 0 ? "" : ",")
                    .append("{\"field\":")
                    .append(HttpJson.quote(p.field()))
                    .append(",\"message\":")
                    .append(HttpJson.quote(p.message()))
                    .append('}');
        }
        HttpJson.respond(exchange, 422, json.append(']').toString());
    }

    /** The request's JSON object, at most 64 KiB. */
    private static java.util.Map<String, Object> body(HttpExchange exchange)
            throws ConfigDatabase.Refused, IOException {
        byte[] bytes;
        try (java.io.InputStream in = exchange.getRequestBody()) {
            bytes = in.readNBytes(64 * 1024 + 1);
        }
        if (bytes.length > 64 * 1024) {
            throw new ConfigDatabase.Refused(413, "at most 64 KiB");
        }
        try {
            return JsonBody.parse(new String(bytes, java.nio.charset.StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            throw new ConfigDatabase.Refused(400, e.getMessage());
        }
    }

    /** {@code settings}: an object of strings, numbers and booleans, the keys a file's virtual server has. */
    private static java.util.Map<String, String> settings(java.util.Map<String, Object> body)
            throws ConfigDatabase.Refused {
        Object settings = body.getOrDefault("settings", java.util.Map.of());
        if (!(settings instanceof java.util.Map<?, ?> map)) {
            throw new ConfigDatabase.Refused(
                    422, java.util.List.of(new ConfigDatabase.Problem("settings", "an object expected")));
        }
        java.util.Map<String, String> out = new java.util.TreeMap<>();
        for (java.util.Map.Entry<?, ?> e : map.entrySet()) {
            if (!(e.getValue() instanceof String v)) {
                throw new ConfigDatabase.Refused(
                        422,
                        java.util.List.of(new ConfigDatabase.Problem(
                                String.valueOf(e.getKey()), "a string, number or boolean expected")));
            }
            out.put(String.valueOf(e.getKey()), v);
        }
        return out;
    }

    /** What deleting virtual server {@code name} stops: its NAS entries and the ports it listens on. */
    private void impact(HttpExchange exchange, ApiTokens.Scope scope, String name) throws IOException {
        VirtualServers.VirtualServer v = server.virtualServers().named(name);
        if (v == null || !scope.reaches(name)) {
            HttpJson.respond(exchange, 404, "{\"error\":\"no such virtual server\"}");
            return;
        }
        StringBuilder json = new StringBuilder("{\"name\":")
                .append(HttpJson.quote(name))
                .append(",\"source\":")
                .append(HttpJson.quote(server.source(name)))
                .append(",\"nasEntries\":[");
        boolean first = true;
        for (NasClient c : server.registry().clients()) {
            if (server.registry().virtualServerOf(c) == v.index()) {
                json.append(first ? "" : ",").append(HttpJson.quote(c.name()));
                first = false;
            }
        }
        json.append("],\"ports\":[");
        first = true;
        for (String port : server.listening(v).keySet()) {
            json.append(first ? "" : ",").append(HttpJson.quote(port));
            first = false;
        }
        json.append("],\"requests\":")
                .append(server.virtualServerStats().accounting(v.index())
                        + server.virtualServerStats().access(v.index()))
                .append('}');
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
        for (PortKind kind : v.peerPorts().keySet()) { // RadSec, DTLS, TACACS+, TCP (V5b–V5d), in kind order
            stream(json, kind.apiSocket, kind.apiTransport, server.port(v, kind));
        }
        RadiusServer.Authentication auth = server.authentication(v.index());
        json.append(']');
        boolean noPools = true;
        for (ConnectionPool p : ConnectionPool.values()) { // its own connection pools (ADR 0074)
            RadiusServer.Pool pool = server.pool(v, p);
            if (pool != null) {
                json.append(noPools ? ",\"pools\":[" : ",")
                        .append("{\"pool\":\"")
                        .append(p.wireName)
                        .append("\",\"size\":")
                        .append(pool.size())
                        .append(",\"open\":")
                        .append(pool.open())
                        .append(",\"refused\":")
                        .append(pool.refused())
                        .append('}');
                noPools = false;
            }
        }
        if (!noPools) {
            json.append(']');
        }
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

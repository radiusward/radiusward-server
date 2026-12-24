/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import io.radiusward.common.config.ConfigException;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;
import java.util.List;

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

    /** On its own thread: it may wait on the configuration database ({@link JsonApi#onOwnThread}). */
    private final com.sun.net.httpserver.HttpHandler own = JsonApi.onOwnThread("virtual-servers-api", this::answer);

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        own.handle(exchange);
    }

    private void answer(HttpExchange exchange) throws IOException {
        ApiTokens.Scope scope = tokens.scope(exchange);
        if (scope == null) {
            HttpJson.error(exchange, 401, "missing or wrong bearer token");
            return;
        }
        String path = exchange.getRequestURI().getPath();
        java.util.regex.Matcher close = java.util.regex.Pattern.compile(PATH + "/([a-z0-9-]+)/ports/(\\d{1,5})/close")
                .matcher(path);
        if (exchange.getRequestMethod().equals("POST") && close.matches()) { // V5a: a moved-away port
            String name = close.group(1);
            if (!scope.unrestricted() && scope.reaches(name)) {
                HttpJson.error(exchange, 403, "a virtual server's own token reads only");
                return;
            }
            int port = Integer.parseInt(close.group(2));
            ServerPorts.PortClose result = scope.reaches(name)
                    ? server.closeDrainingPort(name, port)
                    : ServerPorts.PortClose.NO_SUCH_VIRTUAL_SERVER;
            switch (result) {
                case NO_SUCH_VIRTUAL_SERVER -> {
                    HttpJson.error(exchange, 404, "no such virtual server");
                    return;
                }
                case DEFAULT -> {
                    HttpJson.error(exchange, 409, "default's ports change with a restart");
                    return;
                }
                case LISTENING -> {
                    HttpJson.error(
                            exchange,
                            409,
                            "virtual server " + name + " listens on port " + port
                                    + " now; only a port it moved away from (draining) is closed");
                    return;
                }
                case NO_SUCH_PORT -> {
                    HttpJson.error(exchange, 404, "virtual server " + name + " has no port " + port);
                    return;
                }
                case CLOSING -> {}
            }
            HttpJson.respond(
                    exchange,
                    202,
                    new JsonWriter()
                            .field("closing", Integer.parseInt(close.group(2)))
                            .finish());
            return;
        }
        if (!exchange.getRequestMethod().equals("GET")
                || path.endsWith("/impact")) { // V6c: writes, and what a deletion would stop
            writes(exchange, scope, path);
            return;
        }
        if (path.equals(PATH) || path.equals(PATH + "/")) {
            VirtualServers.Transports t = server.virtualServers().transports();
            JsonWriter json = new JsonWriter()
                    .object("transports") // what a new virtual server's ports may use; each changes with a restart
                    .field("auth", t.auth())
                    .field("radsec", t.radsec())
                    .field("dtls", t.dtls())
                    .field("tcp", t.tcp())
                    .field("tacacs", t.tacacs())
                    .end()
                    .array("virtualServers");
            for (VirtualServers.VirtualServer v : server.virtualServers().all()) {
                if (!scope.reaches(v.name())) {
                    continue; // a virtual server's token sees itself only
                }
                write(json.object(), v);
                json.end();
            }
            HttpJson.respond(exchange, 200, json.finish());
            return;
        }
        String name = path.startsWith(PATH + "/") ? path.substring(PATH.length() + 1) : "";
        VirtualServers.VirtualServer v = server.virtualServers().named(name);
        ConfigDatabase stored = server.configDatabase();
        ConfigRow storedRow = v == null && stored != null ? stored.row(name) : null; // read once: a poll may replace it
        if (storedRow != null && scope.reaches(name)) {
            refusedRow(exchange, stored, storedRow); // stored but never applied: still to be read, fixed or deleted
            return;
        }
        if (v == null || !scope.reaches(v.name())) { // another's is as unknown as none
            HttpJson.error(exchange, 404, "no such virtual server");
            return;
        }
        JsonWriter json = new JsonWriter();
        write(json, v);
        ConfigDatabase database = server.configDatabase();
        ConfigRow row = database == null || !server.source(name).equals("database") ? null : database.row(name);
        if (row != null) { // V6c/V6d: what the API changes, and every server's ports
            json.field("version", row.version()).fields("settings", redacted(row.settings()));
            secretNames(json, row);
            if (row.secret() != null) {
                json.object("catchAll")
                        .field("entry", ConfigRowProperties.catchAllEntry(name))
                        .field(
                                "previousUntil",
                                row.previousUntil() == null
                                        ? null
                                        : row.previousUntil().toString())
                        .end();
            }
            servers(json, database, name);
            exchange.getResponseHeaders().set("ETag", "\"" + row.version() + "\"");
        }
        HttpJson.respond(exchange, 200, json.finish());
    }

    /**
     * Settings as shown: a value whose key names a secret ({@code password}, {@code secret}, {@code token}, the keys
     * {@link ConfigRowProperties#virtualServerSecret} names) is never shown unless it only names where it comes from
     * ({@code ${env:...}}). A row written through the API holds them sealed apart, listed by name only (V6e); one
     * written before may still hold them here. A TLS {@code .key} is the path of a file and is shown.
     */
    static java.util.Map<String, String> redacted(java.util.Map<String, String> settings) {
        java.util.Map<String, String> out = new java.util.TreeMap<>();
        settings.forEach((k, v) -> {
            String last = k.substring(k.lastIndexOf('.') + 1).toLowerCase(java.util.Locale.ROOT);
            boolean secret = ConfigRowProperties.virtualServerSecret(k)
                    || last.contains("password")
                    || last.contains("secret")
                    || last.equals("token");
            out.put(k, secret && !v.trim().startsWith("${") ? "(hidden)" : v);
        });
        return out;
    }

    private static String refusedJson(String name, ConfigRow row, String why) {
        JsonWriter json = new JsonWriter()
                .field("name", name)
                .field("source", "database")
                .field("version", row.version())
                .fields("settings", redacted(row.settings()));
        secretNames(json, row);
        return json.field("applied", false).field("refused", why).finish();
    }

    /**
     * V6f: whether a store with the settings as typed opens and answers, before they are saved. {@code {"store":
     * "staff", "settings": {"type": "sql", "url": …}, "secrets": {"password": …}}}; a secret not sent is the one
     * sealed for that store of virtual server {@code name}, if it has one. Nothing is stored; the answer is {@code
     * {"ok": true, "millis": 40}} or {@code {"ok": false, "message": …}}.
     */
    private void storeCheck(HttpExchange exchange, String name) throws IOException {
        try {
            if (server.virtualServers().named(name) == null) {
                HttpJson.error(exchange, 404, "no such virtual server");
                return;
            }
            java.util.Map<String, Object> body = JsonApi.body(exchange);
            Object store = body.get("store");
            if (!(store instanceof String s) || !s.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,62}")) {
                throw new ConfigWrites.Refused(
                        422, java.util.List.of(new ConfigWrites.Problem("store", "a store's name, required")));
            }
            java.util.Map<String, String> settings = new java.util.TreeMap<>(JsonApi.settings(body));
            java.util.Map<String, String> secrets = JsonApi.secrets(body, false);
            ConfigDatabase database = server.configDatabase();
            if (database != null && server.source(name).equals("database")) {
                sealedSecrets(database, name, s).forEach(settings::put); // what it has, unless typed again
            }
            settings.putAll(secrets);
            StoreCheck.Result result = server.checkStore(s, settings);
            if (result == null) {
                HttpJson.error(exchange, 409, "this RADIUS server does no authentication (server.auth.enabled)");
                return;
            }
            JsonWriter json = new JsonWriter().field("store", s).field("ok", result.ok());
            if (result.ok()) {
                json.field("millis", result.millis());
            } else {
                json.field("message", result.message());
            }
            HttpJson.respond(exchange, 200, json.finish());
        } catch (ConfigWrites.Refused e) {
            JsonApi.refused(exchange, e);
        }
    }

    /**
     * V5g: how virtual server {@code name} would decide a PAP login, without a device: {@code {"user": …, "password":
     * …, "nas": "lobby-ap" (optional), "attributes": {"Called-Station-Id": …}}}. Nothing is leased, held or logged as a
     * login; the answer is {@code {"decision": "Access-Accept", "reason": …, "steps": [...]}}, never the password.
     */
    private void loginTest(HttpExchange exchange, String name) throws IOException {
        try {
            java.util.Map<String, Object> body = JsonApi.body(exchange);
            if (!(body.get("user") instanceof String user) || user.isBlank()) {
                throw new ConfigWrites.Refused(
                        422, java.util.List.of(new ConfigWrites.Problem("user", "a user name, required")));
            }
            String password = body.get("password") instanceof String p ? p : "";
            String nas = body.get("nas") instanceof String n ? n : null;
            java.util.Map<String, String> attributes = new java.util.LinkedHashMap<>();
            if (body.get("attributes") instanceof java.util.Map<?, ?> a) {
                a.forEach((k, val) -> attributes.put(String.valueOf(k), String.valueOf(val)));
            }
            LoginTest.Result r;
            try {
                r = server.testLogin(name, nas, user, password, attributes);
            } catch (IllegalArgumentException e) {
                throw new ConfigWrites.Refused(422, java.util.List.of(new ConfigWrites.Problem("nas", e.getMessage())));
            }
            if (r == null) {
                boolean known = server.virtualServers().named(name) != null;
                HttpJson.error(
                        exchange,
                        known ? 409 : 404,
                        known
                                ? "this RADIUS server does no authentication (server.auth.enabled)"
                                : "no such virtual server");
                return;
            }
            LOG.info("login test on virtual server {}: user {} -> {}", name, user, r.decision()); // never the password
            JsonWriter json = new JsonWriter()
                    .field("virtualServer", name)
                    .field("user", user)
                    .field("decision", r.decision())
                    .field("reason", r.reason())
                    .array("steps");
            r.steps().forEach(json::value);
            HttpJson.respond(exchange, 200, json.end().finish());
        } catch (ConfigWrites.Refused e) {
            JsonApi.refused(exchange, e);
        }
    }

    /** The secrets sealed for store {@code store} of virtual server {@code name}, opened, by their key in the store. */
    static java.util.Map<String, String> sealedSecrets(ConfigDatabase database, String name, String store) {
        java.util.Map<String, String> out = new java.util.TreeMap<>();
        ConfigRow row = database.row(name);
        if (row == null || row.secrets().isEmpty()) {
            return out;
        }
        String prefix = "virtual-server." + name + ".auth.store." + store + ".";
        database.rowProperties().of(row, database.file()).forEach((k, v) -> {
            if (k.startsWith(prefix)
                    && row.secrets().containsKey(k.substring(("virtual-server." + name + ".").length()))) {
                out.put(k.substring(prefix.length()), v);
            }
        });
        return out;
    }

    /** A row's secret settings by name only (V6e): what it has, never a value, sealed or not. */
    private static void secretNames(JsonWriter json, ConfigRow row) {
        json.array("secrets");
        new java.util.TreeSet<>(row.secrets().keySet()).forEach(json::value);
        json.end();
    }

    /** A row of the database that this server has not applied: its version, settings and why. */
    private static void refusedRow(HttpExchange exchange, ConfigDatabase database, ConfigRow row) throws IOException {
        String name = row.name();
        String why = database.refusal(name); // null if it was applied meanwhile
        exchange.getResponseHeaders().set("ETag", "\"" + row.version() + "\"");
        HttpJson.respond(exchange, 200, refusedJson(name, row, why));
    }

    /** Every server's ports of {@code name} from {@code server_port_state} (V6d); {@code stale}: not reported lately. */
    private static void servers(JsonWriter json, ConfigDatabase database, String name) {
        java.util.List<PortStateRow> rows;
        try {
            rows = database.ports(name);
        } catch (java.sql.SQLException e) {
            json.field("servers", (String) null).field("serversError", ConfigDatabase.UNREADABLE);
            return;
        }
        json.array("servers");
        for (PortStateRow p : rows) {
            json.object()
                    .field("server", p.serverId())
                    .field("transport", p.transport())
                    .field("address", p.address())
                    .field("port", p.port())
                    .field("state", p.state());
            if (p.error() != null) {
                json.field("error", p.error());
            }
            if (p.requestsPerMinute() != null) {
                json.field("requestsPerMinute", p.requestsPerMinute());
            }
            if (p.exposed() != null) {
                json.field("exposed", p.exposed());
            }
            json.field("updatedAt", p.updatedAt().toString())
                    .field("stale", p.stale()) // by the database's clock
                    .end();
        }
        json.end();
    }

    private static final org.apache.logging.log4j.Logger LOG =
            org.apache.logging.log4j.LogManager.getLogger(VirtualServersApi.class);

    private static final java.util.regex.Pattern ONE = java.util.regex.Pattern.compile(PATH + "/([a-z0-9-]+)");
    private static final java.util.regex.Pattern SECRET =
            java.util.regex.Pattern.compile(PATH + "/([a-z0-9-]+)/secret/(rotate|end-overlap)");
    private static final java.util.regex.Pattern TOKEN =
            java.util.regex.Pattern.compile(PATH + "/([a-z0-9-]+)/api-token/(rotate|end-overlap)");
    private static final java.util.regex.Pattern IMPACT =
            java.util.regex.Pattern.compile(PATH + "/([a-z0-9-]+)/impact");
    private static final java.util.regex.Pattern STORE_CHECK =
            java.util.regex.Pattern.compile(PATH + "/([a-z0-9-]+)/store-check");
    private static final java.util.regex.Pattern LOGIN_TEST =
            java.util.regex.Pattern.compile(PATH + "/([a-z0-9-]+)/login-test");

    /** The writes of V6c; a virtual server's own token reads only. */
    private void writes(HttpExchange exchange, ApiTokens.Scope scope, String path) throws IOException {
        String method = exchange.getRequestMethod();
        java.util.regex.Matcher impact = IMPACT.matcher(path);
        if (method.equals("GET") && impact.matches()) {
            impact(exchange, scope, impact.group(1));
            return;
        }
        if (!scope.unrestricted()) {
            HttpJson.error(exchange, 403, "a virtual server's own token reads only");
            return;
        }
        java.util.regex.Matcher check = STORE_CHECK.matcher(path);
        if (method.equals("POST") && check.matches()) {
            storeCheck(exchange, check.group(1));
            return;
        }
        java.util.regex.Matcher test = LOGIN_TEST.matcher(path);
        if (method.equals("POST") && test.matches()) {
            loginTest(exchange, test.group(1));
            return;
        }
        ConfigDatabase database = server.configDatabase();
        if (database == null) {
            HttpJson.error(
                    exchange,
                    409,
                    "no configuration database (config.sql.url): virtual servers come from the configuration file");
            return;
        }
        String by = "config.api.token";
        java.util.regex.Matcher one = ONE.matcher(path);
        java.util.regex.Matcher secret = SECRET.matcher(path);
        java.util.regex.Matcher token = TOKEN.matcher(path);
        try {
            if (method.equals("POST") && (path.equals(PATH) || path.equals(PATH + "/"))) {
                java.util.Map<String, Object> body = JsonApi.body(exchange);
                Object name = body.get("name");
                if (!(name instanceof String n)) {
                    throw new ConfigWrites.Refused(
                            422, java.util.List.of(new ConfigWrites.Problem("name", "a string, required")));
                }
                ConfigWrites.Written w =
                        database.writes().create(n, JsonApi.settings(body), JsonApi.secrets(body, false), by);
                written(exchange, 201, n, w, failedPorts(n, w));
            } else if (method.equals("PUT") && one.matches()) {
                Long expected = JsonApi.ifMatch(exchange);
                if (expected == null) {
                    return;
                }
                java.util.Map<String, Object> body = JsonApi.body(exchange);
                ConfigWrites.Written w = database.writes()
                        .replace(one.group(1), JsonApi.settings(body), JsonApi.secrets(body, true), expected, by);
                written(exchange, 200, one.group(1), w, failedPorts(one.group(1), w));
            } else if (method.equals("DELETE") && one.matches()) {
                Long expected = JsonApi.ifMatch(exchange);
                if (expected == null) {
                    return;
                }
                database.writes().delete(one.group(1), expected, by);
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
            } else if (method.equals("POST")
                    && token.matches()
                    && token.group(2).equals("rotate")) {
                java.util.Map<String, Object> body = JsonApi.body(exchange);
                java.time.Duration overlap;
                try {
                    overlap = io.radiusward.common.config.Config.of(
                                    java.util.Map.of("overlap", String.valueOf(body.getOrDefault("overlap", "24h"))))
                            .duration("overlap", java.time.Duration.ofHours(24));
                } catch (ConfigException e) {
                    throw new ConfigWrites.Refused(
                            422, java.util.List.of(new ConfigWrites.Problem("overlap", "a duration, e.g. 24h")));
                }
                ConfigWrites.Written w = database.writes().rotateToken(token.group(1), overlap, by);
                JsonWriter json = new JsonWriter()
                        .field("name", token.group(1))
                        .field("version", w.version())
                        .field("token", w.secret()); // shown once: stored sealed, never answered again
                json.field(
                        "previousUntil",
                        w.previousUntil() == null ? null : w.previousUntil().toString());
                exchange.getResponseHeaders().set("ETag", "\"" + w.version() + "\"");
                exchange.getResponseHeaders().set("Cache-Control", "no-store");
                HttpJson.respond(exchange, 200, json.finish());
            } else if (method.equals("POST") && token.matches()) {
                database.writes().endTokenOverlap(token.group(1), by);
                HttpJson.respond(
                        exchange,
                        200,
                        new JsonWriter()
                                .field("name", token.group(1))
                                .field("previousUntil", (String) null)
                                .finish());
            } else if (method.equals("POST")
                    && secret.matches()
                    && secret.group(2).equals("rotate")) {
                java.util.Map<String, Object> body = JsonApi.body(exchange);
                java.time.Duration overlap;
                try {
                    overlap = io.radiusward.common.config.Config.of(
                                    java.util.Map.of("overlap", String.valueOf(body.getOrDefault("overlap", "24h"))))
                            .duration("overlap", java.time.Duration.ofHours(24));
                } catch (ConfigException e) {
                    throw new ConfigWrites.Refused(
                            422, java.util.List.of(new ConfigWrites.Problem("overlap", "a duration, e.g. 24h")));
                }
                ConfigWrites.Written w = database.writes().rotate(secret.group(1), overlap, by);
                written(exchange, 200, secret.group(1), w);
            } else if (method.equals("POST") && secret.matches()) {
                database.writes().endOverlap(secret.group(1), by);
                HttpJson.respond(
                        exchange,
                        200,
                        new JsonWriter()
                                .field("name", secret.group(1))
                                .field("previous", (String) null)
                                .finish());
            } else {
                HttpJson.error(exchange, 405, "not a request of /virtual-servers");
            }
        } catch (ConfigWrites.Refused e) {
            JsonApi.refused(exchange, e);
        }
    }

    private static void written(HttpExchange exchange, int status, String name, ConfigWrites.Written w)
            throws IOException {
        written(exchange, status, name, w, List.of());
    }

    /** A port of a virtual server just written that did not bind: what and why. */
    record FailedPort(PortKind kind, int port, String error) {}

    /** How long a write waits for its virtual server's ports before it answers. */
    static final java.time.Duration PORTS_WAIT = java.time.Duration.ofSeconds(2);

    /**
     * Applied here, the written virtual server's ports are opened when the agents next work: waits up to
     * {@link #PORTS_WAIT} for each to listen, and names those that failed to bind (taken by another program) or are
     * not listening yet. Stored and applied all the same: the answer only says it.
     */
    private List<FailedPort> failedPorts(String name, ConfigWrites.Written w) {
        if (w.refusal() != null) {
            return List.of();
        }
        long until = System.nanoTime() + PORTS_WAIT.toNanos();
        while (true) {
            VirtualServers.VirtualServer v = server.virtualServers().named(name);
            if (v == null) {
                return List.of();
            }
            List<FailedPort> problems = new java.util.ArrayList<>();
            boolean waiting = false;
            for (java.util.Map.Entry<PortKind, Integer> e : v.ports().entrySet()) {
                PortKind kind = e.getKey();
                int want = e.getValue();
                int listening = server.port(v, kind);
                if (listening > 0 && (want == 0 || listening == want)) {
                    continue;
                }
                String error = failure(v.index(), kind, want);
                if (error == null) {
                    waiting = true;
                    problems.add(new FailedPort(kind, want, "not listening yet"));
                } else {
                    problems.add(new FailedPort(kind, want, error));
                }
            }
            if (!waiting || System.nanoTime() - until >= 0) {
                return problems;
            }
            try {
                Thread.sleep(20); // the management server's thread: the agents open the sockets meanwhile
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return problems;
            }
        }
    }

    /** Why virtual server {@code index}'s {@code kind} port {@code want} failed to bind; {@code null} if it did not. */
    private String failure(int index, PortKind kind, int want) {
        for (ServerPorts.PortReport p : server.portReports()) {
            if (p.virtualServer() == index
                    && p.kind() == kind
                    && p.state() == ServerPorts.PortState.FAILED
                    && (p.port() == want || !kind.protocol.equals("udp"))) { // a stream kind fails one port at a time
                return p.error();
            }
        }
        return null;
    }

    private static void written(
            HttpExchange exchange, int status, String name, ConfigWrites.Written w, List<FailedPort> failed)
            throws IOException {
        JsonWriter json = new JsonWriter().field("name", name).field("version", w.version());
        if (w.secret() != null) { // shown this once: the database has it sealed, nothing logs it
            json.field("secret", w.secret());
        }
        if (w.previousUntil() != null) {
            json.field("previousUntil", w.previousUntil().toString());
        }
        json.field("applied", w.refusal() == null); // stored either way; this server's verdict
        if (w.refusal() != null) {
            json.field("refused", w.refusal());
        }
        if (!failed.isEmpty()) { // applied, but these ports do not listen: taken by another program, or not yet
            json.array("failedPorts");
            for (FailedPort f : failed) {
                json.object()
                        .field("socket", f.kind().apiSocket)
                        .field("transport", f.kind().apiTransport)
                        .field("port", f.port())
                        .field("error", f.error())
                        .end();
            }
            json.end();
        }
        exchange.getResponseHeaders().set("ETag", "\"" + w.version() + "\"");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        HttpJson.respond(exchange, status, json.finish());
    }

    /** What deleting virtual server {@code name} stops: its NAS entries and the ports it listens on. */
    private void impact(HttpExchange exchange, ApiTokens.Scope scope, String name) throws IOException {
        VirtualServers.VirtualServer v = server.virtualServers().named(name);
        if (v == null || !scope.reaches(name)) {
            HttpJson.error(exchange, 404, "no such virtual server");
            return;
        }
        JsonWriter json = new JsonWriter()
                .field("name", name)
                .field("source", server.source(name))
                .array("nasEntries");
        for (NasClient c : server.registry().clients()) {
            if (server.registry().virtualServerOf(c) == v.index()) {
                json.value(c.name());
            }
        }
        json.end().array("ports");
        for (String port : server.listening(v).keySet()) {
            json.value(port);
        }
        json.end()
                .field(
                        "requests",
                        server.virtualServerStats().accounting(v.index())
                                + server.virtualServerStats().access(v.index()));
        HttpJson.respond(exchange, 200, json.finish());
    }

    /**
     * Virtual server {@code index}'s {@code kind} ports other than the one it listens on: draining (with the requests
     * or connections still there, which tell whether NAS clients have moved over) and failed (with why).
     */
    private static void others(JsonWriter json, PortKind kind, List<ServerPorts.PortReport> reports, int index) {
        for (ServerPorts.PortReport p : reports) {
            if (p.virtualServer() != index || p.kind() != kind || p.state() == ServerPorts.PortState.LISTENING) {
                continue;
            }
            json.object()
                    .field("socket", kind.apiSocket)
                    .field("transport", kind.apiTransport)
                    .field("port", p.port())
                    .field("state", p.state().name().toLowerCase(java.util.Locale.ROOT));
            if (p.state() == ServerPorts.PortState.DRAINING) {
                if (kind == PortKind.ACCOUNTING || kind == PortKind.AUTH) {
                    json.field("requests", p.requests()); // rising: NAS clients still send there
                } else if (kind != PortKind.DTLS) { // DTLS associations are not counted by listener
                    json.field("connections", p.connections()); // still open there: closing the port ends them
                }
            }
            if (p.error() != null) {
                json.field("error", p.error());
            }
            json.end();
        }
    }

    /** One virtual server's fields, into the object {@code json} has open: name, source, ports, its NAS entries. */
    private void write(JsonWriter json, VirtualServers.VirtualServer v) {
        VirtualServerStats stats = server.virtualServerStats();
        json.field("name", v.name())
                .field("source", server.source(v.name())) // file or database (V6a)
                .field("host", v.host())
                .array("ports");
        List<ServerPorts.PortReport> reports = server.portReports();
        if (v.accountingPort() >= 0) { // none without RADIUS over UDP (ADR 0074, UDP off)
            port(json, "accounting", server.accountingPort(v.name()), stats.accounting(v.index()));
        }
        others(json, PortKind.ACCOUNTING, reports, v.index());
        if (v.authPort() >= 0) {
            port(json, "auth", server.authPort(v.name()), stats.access(v.index()));
            others(json, PortKind.AUTH, reports, v.index());
        }
        // RadSec, DTLS, TACACS+, TCP (V5b–V5d), in kind order: its own, and default's from radsec.* and tacacs.*,
        // which are no peer ports of its own but listen for it all the same
        java.util.Set<PortKind> streams = java.util.EnumSet.noneOf(PortKind.class);
        streams.addAll(v.peerPorts().keySet());
        server.listening(v).values().stream()
                .filter(k -> k != PortKind.ACCOUNTING && k != PortKind.AUTH)
                .forEach(streams::add);
        for (PortKind kind : streams) {
            stream(
                    json,
                    kind.apiSocket,
                    kind.apiTransport,
                    server.port(v, kind),
                    certificate(v, kind),
                    server.trustedCas(v, kind));
            others(json, kind, reports, v.index());
        }
        json.end();
        boolean pools = false;
        for (ConnectionPool p : ConnectionPool.values()) { // its own connection pools (ADR 0074)
            ServerPorts.Pool pool = server.pool(v, p);
            if (pool != null) {
                if (!pools) {
                    json.array("pools");
                    pools = true;
                }
                json.object()
                        .field("pool", p.wireName)
                        .field("size", pool.size())
                        .field("open", pool.open())
                        .field("refused", pool.refused())
                        .end();
            }
        }
        if (pools) {
            json.end();
        }
        java.util.List<String> notExposed = server.notExposed(v); // V5e: listening, missing from the Service
        if (!notExposed.isEmpty()) {
            json.array("notExposed");
            notExposed.forEach(json::value);
            json.end();
        }
        RadiusServer.Authentication auth = server.authentication(v.index());
        json.object("authentication")
                .field("settings", auth.own() ? "own" : "default")
                .array("stores");
        auth.stores().forEach(json::value);
        json.end().array("storeDetails"); // in the order they are asked, with the login methods each answers
        for (RadiusServer.Authentication.Store s : auth.storeDetails()) {
            json.object()
                    .field("name", s.name())
                    .field("type", s.type())
                    .field("pap", true)
                    .field("chap", s.chap())
                    .field("mschap", s.mschap());
            if (s.verifier() != null) {
                json.field("verifier", s.verifier());
            }
            if (!s.path().isEmpty()) {
                json.field("path", s.path()); // a users file: where its users are added
            }
            json.end();
        }
        json.end();
        if (auth.eap() != null) {
            json.object("eap").array("methods");
            auth.eap().methods().forEach(json::value);
            json.end();
            if (!auth.eap().certificate().isEmpty()) {
                json.field("certificate", auth.eap().certificate());
            }
            json.array("trustedCas");
            auth.eap().trustedCas().forEach(json::value);
            json.end();
            json.array("peapInner"); // what PEAP and TTLS offer inside their tunnel, and the TLS versions
            auth.eap().peapInner().forEach(json::value);
            json.end().array("ttlsInner");
            auth.eap().ttlsInner().forEach(json::value);
            json.end().array("tlsVersions");
            auth.eap().tlsVersions().forEach(json::value);
            json.end().end();
        }
        if (!auth.totpMode().isEmpty()) {
            json.object("totp")
                    .field("mode", auth.totpMode())
                    .field("digits", auth.totpDigits())
                    .end();
        }
        if (auth.rejectDelayMillis() >= 0) {
            json.field("rejectDelayMillis", auth.rejectDelayMillis());
        }
        json.array("pools");
        auth.pools().forEach(json::value);
        json.end().array("counters");
        auth.counters().forEach(json::value);
        json.end().field("rules", auth.rules());
        if (!auth.timeZone().isEmpty()) {
            json.field("timeZone", auth.timeZone());
        }
        json.end();
        RadiusServer.Proxying proxying = server.proxying(v.index());
        json.object("proxy").field("settings", proxying.settings()).array("realms");
        proxying.realms().forEach(json::value);
        json.end().end().field("unknownNas", stats.unknownNas(v.index())).array("nas");
        for (NasClient c : server.registry().clients()) {
            if (server.registry().virtualServerOf(c) != v.index()) {
                continue;
            }
            json.object().field("name", c.name());
            NasClient.PreviousSecret p = c.previous();
            if (p != null) { // a rotation: until when the old secret works, and who still uses it (V2c)
                json.object("previousSecret")
                        .field(
                                "until",
                                java.time.Instant.ofEpochMilli(p.untilMillis()).toString())
                        .field("accepted", p.accepted(System.currentTimeMillis()))
                        .field("withPrevious", p.withPrevious())
                        .field("withCurrent", p.withCurrent())
                        .end();
            }
            json.end();
        }
        json.end();
    }

    /** A RadSec or plain TCP listener (V5b); its requests are counted with the UDP socket of their kind. */
    private static void stream(
            JsonWriter json, String socket, String transport, int port, String certificate, List<String> trustedCas) {
        json.object()
                .field("socket", socket)
                .field("transport", transport)
                .field("port", port)
                .field("state", port >= 0 ? "listening" : "starting");
        if (certificate != null) {
            json.field("certificate", certificate);
            json.array("trustedCas"); // whom a device's certificate must be signed by (RFC 2253 subjects)
            trustedCas.forEach(json::value);
            json.end();
        }
        json.end();
    }

    /** {@code own} or {@code default}: whose certificate a TLS listener presents (ADR 0074); {@code null} for plain. */
    private static String certificate(VirtualServers.VirtualServer v, PortKind kind) {
        String family = switch (kind) {
            case RADSEC, DTLS -> VirtualServers.RADSEC_TLS;
            case TACACS_TLS -> VirtualServers.TACACS_TLS;
            default -> null;
        };
        return family == null ? null : v.ownCertificate(family) ? "own" : "default";
    }

    private static void port(JsonWriter json, String socket, int port, long requests) {
        json.object()
                .field("socket", socket)
                .field("transport", "udp")
                .field("port", port)
                .field("state", port >= 0 ? "listening" : "starting")
                .field("requests", requests)
                .end();
    }
}

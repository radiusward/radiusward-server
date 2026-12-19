/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import io.radiusward.common.config.Config;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code /nas-clients} on the management port (ADR 0075), with {@code config.api.token}: every NAS entry this RADIUS
 * server runs — the file's, the configuration database's, and the virtual servers' catch-alls — with its virtual server
 * and settings, never a secret (only the names of those set); with the configuration database also the writes: create,
 * replace with {@code If-Match}, delete. A virtual server's own token reads its own entries and writes nothing.
 */
final class NasClientsApi implements HttpHandler {

    private static final org.apache.logging.log4j.Logger LOG =
            org.apache.logging.log4j.LogManager.getLogger(NasClientsApi.class);

    private static final String PATH = "/nas-clients";
    private static final Pattern ONE = Pattern.compile(PATH + "/([A-Za-z0-9][A-Za-z0-9_-]{0,62})");

    private final ApiTokens tokens;
    private final RadiusServer server;

    NasClientsApi(ApiTokens tokens, RadiusServer server) {
        this.tokens = tokens;
        this.server = server;
    }

    /** As the virtual servers' API: it may wait on the database, so /health and /ready never wait behind it. */
    private static final java.util.concurrent.ExecutorService OWN =
            java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
                Thread t = new Thread(r, "nas-clients-api");
                t.setDaemon(true);
                return t;
            });

    @Override
    public void handle(HttpExchange exchange) {
        OWN.execute(() -> {
            try {
                answer(exchange);
            } catch (IOException e) {
                exchange.close();
            } catch (RuntimeException e) {
                LOG.error(
                        "{} {} failed",
                        exchange.getRequestMethod(),
                        exchange.getRequestURI().getPath(),
                        e);
                try {
                    HttpJson.error(exchange, 500, "the request failed; the RADIUS server's log has why");
                } catch (IOException | RuntimeException alreadyAnswering) {
                    exchange.close();
                }
            }
        });
    }

    /** One NAS entry as the API shows it. */
    record Entry(
            String name,
            String source,
            String virtualServer,
            SortedMap<String, String> settings,
            Set<String> secrets,
            long version,
            String refused) {}

    private void answer(HttpExchange exchange) throws IOException {
        ApiTokens.Scope scope = tokens.scope(exchange);
        if (scope == null) {
            HttpJson.error(exchange, 401, "missing or wrong bearer token");
            return;
        }
        String path = exchange.getRequestURI().getPath();
        String method = exchange.getRequestMethod();
        if (!method.equals("GET")) {
            writes(exchange, scope, path, method);
            return;
        }
        Map<String, Entry> all = entries();
        if (path.equals(PATH) || path.equals(PATH + "/")) {
            String only = query(exchange, "virtual-server");
            JsonWriter json = new JsonWriter().array("nasClients");
            for (Entry e : all.values()) {
                if (scope.reaches(e.virtualServer()) && (only == null || only.equals(e.virtualServer()))) {
                    write(json.object(), e);
                    json.end();
                }
            }
            HttpJson.respond(exchange, 200, json.finish());
            return;
        }
        Matcher one = ONE.matcher(path);
        Entry e = one.matches() ? all.get(one.group(1)) : null;
        if (e == null || !scope.reaches(e.virtualServer())) { // another virtual server's is as unknown as none
            HttpJson.error(exchange, 404, "no such NAS entry");
            return;
        }
        if (e.version() >= 0) {
            exchange.getResponseHeaders().set("ETag", "\"" + e.version() + "\"");
        }
        JsonWriter json = new JsonWriter();
        write(json, e);
        HttpJson.respond(exchange, 200, json.finish());
    }

    /**
     * Every entry by name: those running (from the settings the server runs) and the database's rows stored but not in
     * use, with why. Sources: {@code file}, {@code database}, {@code catch-all} (a virtual server's, ADR 0074 V6b).
     */
    private Map<String, Entry> entries() {
        Map<String, Entry> out = new TreeMap<>();
        ConfigDatabase db = server.configDatabase();
        Set<String> fromDb = db == null ? Set.of() : db.nasNames();
        Set<String> catchAlls = new TreeSet<>();
        if (db != null) {
            for (String v : db.names()) {
                catchAlls.add(ConfigRowProperties.catchAllEntry(v));
            }
        }
        Config running = server.running();
        if (running != null) {
            for (String name : running.names("nas")) {
                if (name.equals("dynamic")) {
                    continue; // nas.dynamic.* is a look-up, not an entry (ADR 0046)
                }
                SortedMap<String, String> settings = new TreeMap<>();
                Set<String> secrets = new TreeSet<>();
                running.subset("nas." + name).forEach((k, v) -> {
                    if (ConfigRowProperties.secretSetting(k)) {
                        secrets.add(k);
                    } else {
                        settings.put(k, v);
                    }
                });
                String source = fromDb.contains(name) ? "database" : catchAlls.contains(name) ? "catch-all" : "file";
                ConfigRow row = source.equals("database") ? db.nasRow(name) : null;
                out.put(
                        name,
                        new Entry(
                                name,
                                source,
                                settings.getOrDefault("virtual-server", VirtualServers.DEFAULT),
                                settings,
                                secrets,
                                row == null ? -1 : row.version(),
                                row == null ? null : db.nasRefusal(name)));
            }
        }
        if (db != null) {
            for (ConfigRow r : db.nasRows()) {
                Entry running1 = out.get(r.name());
                if (running1 != null && running1.source().equals("database") && running1.version() == r.version()) {
                    continue;
                }
                if (running1 != null && running1.source().equals("file")) {
                    continue; // the file's is used; the row's refusal says so in /state
                }
                String why = db.nasRefusal(r.name());
                // stored, not (or only an older version) in use: shown as stored, with why
                out.put(
                        r.name(),
                        new Entry(
                                r.name(),
                                "database",
                                r.settings().getOrDefault("virtual-server", VirtualServers.DEFAULT),
                                new TreeMap<>(r.settings()),
                                new TreeSet<>(r.secrets().keySet()),
                                r.version(),
                                why == null ? "stored; not applied on this server yet" : why));
            }
        }
        return out;
    }

    private static void write(JsonWriter json, Entry e) {
        json.field("name", e.name()).field("source", e.source()).field("virtualServer", e.virtualServer());
        if (e.version() >= 0) {
            json.field("version", e.version());
        }
        json.field("applied", e.refused() == null);
        if (e.refused() != null) {
            json.field("refused", e.refused());
        }
        json.fields("settings", e.settings());
        json.array("secrets");
        e.secrets().forEach(json::value);
        json.end();
    }

    private void writes(HttpExchange exchange, ApiTokens.Scope scope, String path, String method) throws IOException {
        if (!scope.unrestricted()) {
            HttpJson.error(exchange, 403, "a virtual server's own token reads only");
            return;
        }
        ConfigDatabase database = server.configDatabase();
        if (database == null) {
            HttpJson.error(exchange, 409, "no configuration database (config.sql.url): NAS entries come from the file");
            return;
        }
        String by = "config.api.token";
        Matcher one = ONE.matcher(path);
        try {
            if (method.equals("POST") && (path.equals(PATH) || path.equals(PATH + "/"))) {
                Map<String, Object> body = JsonApi.body(exchange);
                if (!(body.get("name") instanceof String name)) {
                    throw new ConfigWrites.Refused(
                            422, List.of(new ConfigWrites.Problem("name", "a string, required")));
                }
                ConfigWrites.NasWritten w = database.writes()
                        .createNas(name, JsonApi.settings(body), secrets(body, false), generate(body), by);
                written(exchange, 201, name, w);
            } else if (method.equals("PUT") && one.matches()) {
                Long expected = JsonApi.ifMatch(exchange);
                if (expected == null) {
                    return;
                }
                Map<String, Object> body = JsonApi.body(exchange);
                ConfigWrites.NasWritten w = database.writes()
                        .replaceNas(
                                one.group(1),
                                JsonApi.settings(body),
                                secrets(body, true),
                                generate(body),
                                expected,
                                by);
                written(exchange, 200, one.group(1), w);
            } else if (method.equals("DELETE") && one.matches()) {
                Long expected = JsonApi.ifMatch(exchange);
                if (expected == null) {
                    return;
                }
                database.writes().deleteNas(one.group(1), expected, by);
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
            } else {
                HttpJson.error(exchange, 405, "not a request of /nas-clients");
            }
        } catch (ConfigWrites.Refused e) {
            JsonApi.refused(exchange, e);
        }
    }

    /** {@code secrets}: an object of strings; on a replace a {@code null} removes that secret. */
    private static Map<String, String> secrets(Map<String, Object> body, boolean nullRemoves)
            throws ConfigWrites.Refused {
        Object secrets = body.getOrDefault("secrets", Map.of());
        if (!(secrets instanceof Map<?, ?> map)) {
            throw new ConfigWrites.Refused(422, List.of(new ConfigWrites.Problem("secrets", "an object expected")));
        }
        Map<String, String> out = new TreeMap<>();
        for (Map.Entry<?, ?> e : map.entrySet()) {
            String key = String.valueOf(e.getKey());
            if (e.getValue() == null && nullRemoves) {
                out.put(key, null);
            } else if (e.getValue() instanceof String v) {
                out.put(key, v);
            } else {
                throw new ConfigWrites.Refused(
                        422,
                        List.of(new ConfigWrites.Problem(
                                "secrets." + key, nullRemoves ? "a string, or null to remove it" : "a string")));
            }
        }
        return out;
    }

    /** {@code generate}: the secrets the server makes, comma-separated ({@code "secret, tacacs.key"}). */
    private static Set<String> generate(Map<String, Object> body) throws ConfigWrites.Refused {
        Object generate = body.getOrDefault("generate", "");
        if (!(generate instanceof String list)) {
            throw new ConfigWrites.Refused(
                    422,
                    List.of(new ConfigWrites.Problem("generate", "secret names, comma-separated, e.g. \"secret\"")));
        }
        Set<String> out = new TreeSet<>();
        for (String k : list.split(",")) {
            if (!k.isBlank()) {
                out.add(k.trim());
            }
        }
        return out;
    }

    private static void written(HttpExchange exchange, int status, String name, ConfigWrites.NasWritten w)
            throws IOException {
        JsonWriter json = new JsonWriter().field("name", name).field("version", w.version());
        if (!w.generated().isEmpty()) { // shown this once: the database has them sealed, nothing logs them
            json.object("secrets");
            w.generated().forEach(json::field);
            json.end();
        }
        json.field("applied", w.refusal() == null);
        if (w.refusal() != null) {
            json.field("refused", w.refusal());
        }
        exchange.getResponseHeaders().set("ETag", "\"" + w.version() + "\"");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        HttpJson.respond(exchange, status, json.finish());
    }

    private static String query(HttpExchange exchange, String key) {
        String q = exchange.getRequestURI().getQuery();
        if (q == null) {
            return null;
        }
        for (String part : q.split("&")) {
            int eq = part.indexOf('=');
            if (eq > 0 && part.substring(0, eq).equals(key)) {
                return java.net.URLDecoder.decode(part.substring(eq + 1), java.nio.charset.StandardCharsets.UTF_8);
            }
        }
        return null;
    }
}

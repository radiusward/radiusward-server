/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code /certificates} on the management port (ADR 0076), with {@code config.api.token}: the certificates of the
 * configuration database — each with what was read from it, never a key — its PEM, a check without storing, and the
 * writes: create, replace with {@code If-Match} (a renewal), delete with {@code If-Match}. A virtual server's own token
 * reads none of them yet and writes nothing.
 */
final class CertificatesApi implements HttpHandler {

    private static final String PATH = "/certificates";
    private static final Pattern ONE = Pattern.compile(PATH + "/([A-Za-z0-9][A-Za-z0-9._-]{0,62})(/pem)?");

    private final ApiTokens tokens;
    private final RadiusServer server;

    CertificatesApi(ApiTokens tokens, RadiusServer server) {
        this.tokens = tokens;
        this.server = server;
    }

    /** On its own thread: it waits on the configuration database ({@link JsonApi#onOwnThread}). */
    private final HttpHandler own = JsonApi.onOwnThread("certificates-api", this::answer);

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
        String method = exchange.getRequestMethod();
        ConfigDatabase database = server.configDatabase();
        try {
            if (method.equals("GET")) {
                read(exchange, scope, database, path);
                return;
            }
            if (!scope.unrestricted()) {
                HttpJson.error(exchange, 403, "a virtual server's own token reads only");
                return;
            }
            if (method.equals("POST") && path.equals(PATH + "/_check")) { // no certificate's name starts with _
                Map<String, Object> body = JsonApi.body(exchange);
                CertificateCheck.Result check =
                        ConfigWrites.checkCertificate(text(body, "kind"), text(body, "pem"), text(body, "key"));
                JsonWriter json = new JsonWriter().field("storable", !check.refused());
                json.array("refusals");
                for (ConfigWrites.Problem p : check.refusals()) {
                    json.object()
                            .field("field", p.field())
                            .field("message", p.message())
                            .end();
                }
                json.end();
                details(json, check);
                exchange.getResponseHeaders().set("Cache-Control", "no-store");
                HttpJson.respond(exchange, 200, json.finish());
                return;
            }
            if (database == null) {
                HttpJson.error(exchange, 409, "no configuration database (config.sql.url): certificates are files");
                return;
            }
            String by = "config.api.token";
            Matcher one = ONE.matcher(path);
            if (method.equals("POST") && (path.equals(PATH) || path.equals(PATH + "/"))) {
                Map<String, Object> body = JsonApi.body(exchange);
                String name = text(body, "name");
                ConfigWrites.CertificateWritten w = database.writes()
                        .createCertificate(name, text(body, "kind"), text(body, "pem"), text(body, "key"), by);
                written(exchange, 201, name, w);
            } else if (method.equals("PUT") && one.matches() && one.group(2) == null) {
                Long expected = JsonApi.ifMatch(exchange);
                if (expected == null) {
                    return;
                }
                Map<String, Object> body = JsonApi.body(exchange);
                ConfigWrites.CertificateWritten w = database.writes()
                        .replaceCertificate(
                                one.group(1), text(body, "kind"), text(body, "pem"), text(body, "key"), expected, by);
                written(exchange, 200, one.group(1), w);
            } else if (method.equals("DELETE") && one.matches() && one.group(2) == null) {
                Long expected = JsonApi.ifMatch(exchange);
                if (expected == null) {
                    return;
                }
                database.writes().deleteCertificate(one.group(1), expected, by);
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
            } else {
                HttpJson.error(exchange, 405, "not a request of /certificates");
            }
        } catch (ConfigWrites.Refused e) {
            JsonApi.refused(exchange, e);
        }
    }

    private void read(HttpExchange exchange, ApiTokens.Scope scope, ConfigDatabase database, String path)
            throws IOException, ConfigWrites.Refused {
        if (path.equals(PATH + "/_loaded")) { // no certificate's name starts with _
            loaded(exchange, scope, database);
            return;
        }
        List<ConfigStore.StoredCertificate> all = List.of();
        io.radiusward.common.config.Config named = database == null ? null : database.named();
        if (database != null && database.source() instanceof ConfigStore store) {
            try {
                all = store.certificates().stream()
                        .filter(c -> scope.unrestricted()
                                || usedBy(named, c.name()).keySet().stream()
                                        .anyMatch(scope::reaches)) // a virtual server's own token: the ones it uses
                        .toList();
            } catch (SQLException e) {
                throw ConfigWrites.unavailable("read", e);
            }
        }
        if (path.equals(PATH) || path.equals(PATH + "/")) {
            JsonWriter json = new JsonWriter().array("certificates");
            for (ConfigStore.StoredCertificate c : all) {
                write(json.object(), c, named);
                json.end();
            }
            HttpJson.respond(exchange, 200, json.finish());
            return;
        }
        Matcher one = ONE.matcher(path);
        ConfigStore.StoredCertificate c = !one.matches()
                ? null
                : all.stream()
                        .filter(s -> s.name().equals(one.group(1)))
                        .findFirst()
                        .orElse(null);
        if (c == null) {
            HttpJson.error(exchange, 404, "no such certificate");
            return;
        }
        exchange.getResponseHeaders().set("ETag", "\"" + c.version() + "\"");
        if (one.group(2) != null) { // its certificates, public: for a device profile; never the key
            byte[] pem = c.pem().getBytes(StandardCharsets.US_ASCII);
            exchange.getResponseHeaders().set("Content-Type", "application/x-pem-file");
            exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"" + c.name() + ".pem\"");
            exchange.sendResponseHeaders(200, pem.length);
            try (var out = exchange.getResponseBody()) {
                out.write(pem);
            }
            return;
        }
        JsonWriter json = new JsonWriter();
        write(json, c, named);
        HttpJson.respond(exchange, 200, json.finish());
    }

    /** A server that has not written its TLS state for this long is shown stale: it may be down. */
    static final java.time.Duration STALE = java.time.Duration.ofMinutes(3);

    /**
     * {@code GET /certificates/_loaded}: what every RADIUS server loaded for each TLS context, this one's as it is now,
     * the others' as they last wrote them to the configuration database. A virtual server's own token sees its own.
     */
    private void loaded(HttpExchange exchange, ApiTokens.Scope scope, ConfigDatabase database)
            throws IOException, ConfigWrites.Refused {
        int self = server.config().serverId();
        java.util.Map<String, TlsCredentials> inUse = server.tlsInUse();
        java.util.Map<String, String> mine = database != null ? database.tlsReports(inUse) : TlsReport.of(inUse, null);
        java.util.Map<Integer, List<ConfigStore.TlsStateRow>> others = new java.util.TreeMap<>();
        if (database != null) {
            try {
                for (ConfigStore.TlsStateRow r : database.tlsRows()) {
                    if (r.serverId() != self) {
                        others.computeIfAbsent(r.serverId(), k -> new java.util.ArrayList<>())
                                .add(r);
                    }
                }
            } catch (SQLException e) {
                throw ConfigWrites.unavailable("read", e);
            }
        }
        JsonWriter json = new JsonWriter().array("servers");
        json.object().field("serverId", self).field("self", true).field("stale", false);
        json.array("uses");
        mine.forEach((use, report) -> {
            if (reaches(scope, use)) {
                json.raw(report);
            }
        });
        json.end().end();
        others.forEach((id, rows) -> {
            java.time.Duration age = rows.stream()
                    .map(ConfigStore.TlsStateRow::age)
                    .min(java.util.Comparator.naturalOrder())
                    .orElseThrow();
            json.object()
                    .field("serverId", id)
                    .field("self", false)
                    .field("stale", age.compareTo(STALE) > 0)
                    .field(
                            "updatedAt",
                            rows.stream()
                                    .map(ConfigStore.TlsStateRow::updatedAt)
                                    .max(java.util.Comparator.naturalOrder())
                                    .orElseThrow()
                                    .toString());
            json.array("uses");
            rows.stream().filter(r -> reaches(scope, r.use())).forEach(r -> json.raw(r.report()));
            json.end().end();
        });
        json.end();
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        HttpJson.respond(exchange, 200, json.finish());
    }

    /** Whether {@code scope} sees use {@code use} ({@code radsec:lounge} is lounge's, {@code radsec} default's). */
    private static boolean reaches(ApiTokens.Scope scope, String use) {
        int colon = use.indexOf(':');
        return scope.unrestricted() || scope.reaches(colon < 0 ? VirtualServers.DEFAULT : use.substring(colon + 1));
    }

    /** A stored certificate as the API shows it: what is read from it now (an expiry shows as it comes), no key. */
    private static void write(
            JsonWriter json, ConfigStore.StoredCertificate c, io.radiusward.common.config.Config named) {
        json.field("name", c.name())
                .field("kind", c.kind())
                .field("version", c.version())
                .field("changedAt", c.changedAt().toString())
                .field("changedBy", c.changedBy());
        CertificateCheck.Result check = c.kind().equals("ca")
                ? CertificateCheck.ca(c.pem(), Instant.now())
                : CertificateCheck.server(c.pem(), null, Instant.now());
        // a stored one passed its checks: what is refused now is time (expired), or the key not given here
        json.array("problems");
        check.refusals().stream().filter(p -> !p.field().equals("key")).forEach(p -> json.value(p.message()));
        json.end();
        json.array("usedBy"); // the settings that name it, by virtual server
        usedBy(named, c.name())
                .forEach((vs, settings) -> settings.forEach(setting -> json.object()
                        .field("virtualServer", vs)
                        .field("setting", setting)
                        .end()));
        json.end();
        details(json, check);
    }

    /** The settings naming stored certificate {@code name}, by virtual server, each without its virtual server's prefix. */
    static Map<String, List<String>> usedBy(io.radiusward.common.config.Config named, String name) {
        Map<String, List<String>> out = new java.util.TreeMap<>();
        if (named == null) {
            return out;
        }
        for (String key : StoredCertificateFiles.namedBy(named, name)) {
            String vs = VirtualServers.DEFAULT;
            String setting = key;
            if (key.startsWith("virtual-server.")) {
                String rest = key.substring("virtual-server.".length());
                vs = rest.substring(0, rest.indexOf('.'));
                setting = rest.substring(vs.length() + 1);
            }
            out.computeIfAbsent(vs, k -> new java.util.ArrayList<>()).add(setting);
        }
        return out;
    }

    private static void details(JsonWriter json, CertificateCheck.Result check) {
        json.field("endsAtRoot", check.endsAtRoot());
        json.array("warnings");
        check.warnings().forEach(json::value);
        json.end();
        TlsReport.details(json, "certificates", check.certificates());
    }

    private static void written(HttpExchange exchange, int status, String name, ConfigWrites.CertificateWritten w)
            throws IOException {
        JsonWriter json = new JsonWriter().field("name", name).field("version", w.version());
        details(json, w.check());
        exchange.getResponseHeaders().set("ETag", "\"" + w.version() + "\"");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        HttpJson.respond(exchange, status, json.finish());
    }

    /** A string field of the body; {@code null} when absent; a refusal when of another type. */
    private static String text(Map<String, Object> body, String field) throws ConfigWrites.Refused {
        Object value = body.get(field);
        if (value == null || value instanceof String) {
            return (String) value;
        }
        throw new ConfigWrites.Refused(422, List.of(new ConfigWrites.Problem(field, "a string")));
    }
}

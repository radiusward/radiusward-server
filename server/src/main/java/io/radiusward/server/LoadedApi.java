/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code GET /loaded} on the management port, with {@code config.api.token} (ADR 0080): what every RADIUS server has
 * loaded, its TACACS+ rules file and NAS entries, this one's as it is now and the others' as they last wrote them to
 * the configuration database; and whether they are the same on every server that reports. Read-only; a virtual
 * server's token is refused: the rules file and the NAS entries are every virtual server's.
 *
 * <pre>
 * {"servers":[{"serverId":1,"self":true,"stale":false,
 *              "tacacs":{"path":"/etc/radiusward/tacacs.rules","rules":4,"sha256":"…","loadedAt":"…"},
 *              "nas":{"entries":12,"sha256":"…","since":"…"}}, …],
 *  "same":{"tacacs":true,"nas":true}}
 * </pre>
 */
final class LoadedApi implements HttpHandler {

    private static final Pattern SHA = Pattern.compile("\"sha256\":\"([0-9a-f]+)\"");

    private final ApiTokens tokens;
    private final RadiusServer server;

    LoadedApi(ApiTokens tokens, RadiusServer server) {
        this.tokens = tokens;
        this.server = server;
    }

    /** On its own thread: it reads the configuration database ({@link JsonApi#onOwnThread}). */
    private final HttpHandler own = JsonApi.onOwnThread("loaded-api", this::answer);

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
        if (!scope.unrestricted()) {
            HttpJson.error(
                    exchange, 403, "the rules file and NAS entries are every virtual server's: config.api.token");
            return;
        }
        if (!exchange.getRequestMethod().equals("GET")) {
            HttpJson.error(exchange, 405, "what the servers loaded comes from their configuration");
            return;
        }
        int self = server.config().serverId();
        SortedMap<Integer, List<ConfigStore.TlsStateRow>> others = new TreeMap<>();
        ConfigDatabase database = server.configDatabase();
        if (database != null) {
            try {
                for (ConfigStore.TlsStateRow r : database.loadedRows()) {
                    if (r.serverId() != self) {
                        others.computeIfAbsent(r.serverId(), k -> new ArrayList<>())
                                .add(r);
                    }
                }
            } catch (SQLException e) {
                JsonApi.refused(exchange, ConfigWrites.unavailable("read", e));
                return;
            }
        }
        Map<String, Set<String>> shas = new TreeMap<>(); // by what: the checksums of the servers that report
        JsonWriter json = new JsonWriter().array("servers");
        json.object().field("serverId", self).field("self", true).field("stale", false);
        server.loadedReports().forEach((what, report) -> {
            json.raw(what, report);
            count(shas, what, report);
        });
        json.end();
        others.forEach((id, rows) -> {
            java.time.Duration age = rows.stream()
                    .map(ConfigStore.TlsStateRow::age)
                    .min(java.util.Comparator.naturalOrder())
                    .orElseThrow();
            boolean stale = age.compareTo(CertificatesApi.STALE) > 0;
            json.object()
                    .field("serverId", id)
                    .field("self", false)
                    .field("stale", stale)
                    .field(
                            "updatedAt",
                            rows.stream()
                                    .map(ConfigStore.TlsStateRow::updatedAt)
                                    .max(java.util.Comparator.naturalOrder())
                                    .orElseThrow()
                                    .toString());
            for (ConfigStore.TlsStateRow r : rows) {
                json.raw(r.use(), r.report());
                if (!stale) { // one that stopped reporting is shown, not compared
                    count(shas, r.use(), r.report());
                }
            }
            json.end();
        });
        json.end();
        json.object("same");
        for (Map.Entry<String, Set<String>> e : shas.entrySet()) {
            json.field(e.getKey(), e.getValue().size() == 1);
        }
        json.end();
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        HttpJson.respond(exchange, 200, json.finish());
    }

    private static void count(Map<String, Set<String>> shas, String what, String report) {
        Matcher m = SHA.matcher(report);
        shas.computeIfAbsent(what, k -> new HashSet<>()).add(m.find() ? m.group(1) : "");
    }
}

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
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * {@code /proxy} and {@code /pools} on the management port (S13), with {@code config.api.token}: what the RADIUS
 * servers' proxies do — realms, pools of home servers, home servers with their status checks, the realms found in DNS
 * — this server's now and the others' as they last wrote them; and the IP pools with their use and leases. Read-only:
 * realms and pools come from the configuration. A virtual server's own token sees what its virtual server uses.
 */
final class ProxyApi implements HttpHandler {

    private final ApiTokens tokens;
    private final RadiusServer server;

    ProxyApi(ApiTokens tokens, RadiusServer server) {
        this.tokens = tokens;
        this.server = server;
    }

    /** On its own thread: it waits on databases ({@link JsonApi#onOwnThread}). */
    private final HttpHandler own = JsonApi.onOwnThread("proxy-api", this::answer);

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
        if (!exchange.getRequestMethod().equals("GET")) {
            HttpJson.error(exchange, 405, "read-only: realms and pools come from the configuration");
            return;
        }
        String path = exchange.getRequestURI().getPath();
        try {
            if (path.equals("/proxy") || path.equals("/proxy/")) {
                proxy(exchange, scope);
            } else if (path.equals("/pools") || path.equals("/pools/")) {
                pools(exchange, scope);
            } else if (path.startsWith("/pools/") && path.endsWith("/leases")) {
                leases(exchange, scope, path.substring("/pools/".length(), path.length() - "/leases".length()));
            } else {
                HttpJson.error(exchange, 404, "not found");
            }
        } catch (ConfigWrites.Refused e) {
            JsonApi.refused(exchange, e);
        }
    }

    /** Every server's proxies: this one's now, the others' from the configuration database, stale after 3 minutes. */
    private void proxy(HttpExchange exchange, ApiTokens.Scope scope) throws IOException, ConfigWrites.Refused {
        int self = server.config().serverId();
        Map<Integer, List<ConfigStore.TlsStateRow>> others = new TreeMap<>();
        ConfigDatabase database = server.configDatabase();
        if (database != null) {
            try {
                for (ConfigStore.TlsStateRow r : database.proxyRows()) {
                    if (r.serverId() != self) {
                        others.computeIfAbsent(r.serverId(), k -> new ArrayList<>())
                                .add(r);
                    }
                }
            } catch (SQLException e) {
                throw ConfigWrites.unavailable("read", e);
            }
        }
        JsonWriter json = new JsonWriter().array("servers");
        json.object().field("serverId", self).field("self", true).field("stale", false);
        json.array("proxies");
        server.proxyReports().values().stream().filter(r -> reaches(scope, r)).forEach(json::raw);
        json.end().end();
        others.forEach((id, rows) -> {
            java.time.Duration age = rows.stream()
                    .map(ConfigStore.TlsStateRow::age)
                    .min(java.util.Comparator.naturalOrder())
                    .orElseThrow();
            json.object()
                    .field("serverId", id)
                    .field("self", false)
                    .field("stale", age.compareTo(CertificatesApi.STALE) > 0)
                    .field(
                            "updatedAt",
                            rows.stream()
                                    .map(ConfigStore.TlsStateRow::updatedAt)
                                    .max(java.util.Comparator.naturalOrder())
                                    .orElseThrow()
                                    .toString());
            json.array("proxies");
            rows.stream()
                    .map(ConfigStore.TlsStateRow::report)
                    .filter(r -> reaches(scope, r))
                    .forEach(json::raw);
            json.end().end();
        });
        json.end();
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        HttpJson.respond(exchange, 200, json.finish());
    }

    /** Whether {@code scope} sees a proxy report: one its virtual server uses. */
    private static boolean reaches(ApiTokens.Scope scope, String report) {
        if (scope.unrestricted()) {
            return true;
        }
        Object used = JsonBody.parse(report).get("virtualServers");
        return used instanceof List<?> list && list.stream().anyMatch(v -> scope.reaches(String.valueOf(v)));
    }

    /** A pool as configured for one or more virtual servers: the configuration it comes from, those using it. */
    private record PoolUse(String name, Config config, IpPools.Pool pool, List<String> virtualServers) {}

    /** The pools of every virtual server's authentication (its own or default's), each once per database. */
    private List<PoolUse> poolUses(ApiTokens.Scope scope) {
        Config running = server.running();
        Map<String, PoolUse> out = new java.util.LinkedHashMap<>();
        if (running == null) {
            return List.of();
        }
        for (VirtualServers.VirtualServer v : server.virtualServers().all()) {
            if (!scope.reaches(v.name())) {
                continue;
            }
            Config view = v.index() == 0 ? running : VirtualServerAuth.of(running, v.name());
            Map<String, IpPools.Pool> pools;
            try {
                pools = IpPools.definitions(view);
            } catch (RuntimeException e) {
                continue; // refused at its reload; what runs is reported by its logins
            }
            for (IpPools.Pool p : pools.values()) {
                String key = p.name() + "@" + view.string("auth.pool.sql.url", "");
                out.computeIfAbsent(key, k -> new PoolUse(p.name(), view, p, new ArrayList<>()))
                        .virtualServers()
                        .add(v.name());
            }
        }
        return List.copyOf(out.values());
    }

    private void pools(HttpExchange exchange, ApiTokens.Scope scope) throws IOException {
        List<PoolUse> uses = poolUses(scope);
        Map<String, Map<String, Long>> counted = new TreeMap<>(); // by database: each asked once
        Map<String, String> problems = new TreeMap<>();
        JsonWriter json = new JsonWriter().array("pools");
        for (PoolUse u : uses) {
            String url = u.config().string("auth.pool.sql.url", "");
            if (!counted.containsKey(url) && !problems.containsKey(url)) {
                try {
                    counted.put(url, IpPools.inUse(u.config()));
                } catch (SQLException e) {
                    problems.put(url, "the pools' database cannot be read: " + e.getMessage());
                }
            }
            IpPools.Pool p = u.pool();
            json.object().field("name", p.name());
            json.array("virtualServers");
            u.virtualServers().forEach(json::value);
            json.end();
            json.array("ranges");
            IpPools.rangesText(p).forEach(json::value);
            json.end();
            if (!p.prefixes().isEmpty()) {
                json.field(
                                "prefix",
                                u.config()
                                        .string("auth.pool." + p.name() + ".prefix", "")
                                        .trim())
                        .field("length", u.config().integer("auth.pool." + p.name() + ".length", 64));
            }
            json.field("attribute", p.attribute())
                    .field("size", IpPools.size(p))
                    .field("leaseSeconds", p.lease().toSeconds())
                    .field("whenEmpty", p.exhausted() ? "accept" : "reject")
                    .field("sessions", u.config().bool("auth.pool.sessions", true));
            Map<String, Long> n = counted.get(url);
            if (n != null) {
                json.field("inUse", n.getOrDefault(p.name(), 0L));
            } else {
                json.field("problem", problems.get(url));
            }
            json.end();
        }
        json.end();
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        HttpJson.respond(exchange, 200, json.finish());
    }

    /** {@code GET /pools/{name}/leases?q=&virtual-server=}: its entries in use, at most 100, matching {@code q}. */
    private void leases(HttpExchange exchange, ApiTokens.Scope scope, String name)
            throws IOException, ConfigWrites.Refused {
        String vs = query(exchange, "virtual-server");
        PoolUse use = poolUses(scope).stream()
                .filter(u -> u.name().equals(name)
                        && (vs == null || u.virtualServers().contains(vs)))
                .findFirst()
                .orElse(null);
        if (use == null) {
            HttpJson.error(exchange, 404, "no such pool");
            return;
        }
        String q = query(exchange, "q");
        List<IpPools.Lease> leases;
        try {
            leases = IpPools.leases(use.config(), name, q == null ? "" : q.trim(), 100);
        } catch (SQLException e) {
            throw new ConfigWrites.Refused(503, "the pools' database cannot be read: " + e.getMessage());
        }
        JsonWriter json = new JsonWriter().field("pool", name).array("leases");
        for (IpPools.Lease l : leases) {
            json.object().field("address", l.address());
            put(json, "user", l.sessionUser() != null ? l.sessionUser() : l.user());
            put(json, "device", l.device());
            put(json, "nas", l.nas());
            if (l.started() != null) {
                json.field("since", l.started().toString());
            } else if (l.expires() != null) {
                json.field("heldUntil", l.expires().toString());
            }
            json.end();
        }
        json.end();
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        HttpJson.respond(exchange, 200, json.finish());
    }

    private static void put(JsonWriter json, String name, String value) {
        if (value != null && !value.isEmpty()) {
            json.field(name, value);
        }
    }

    private static String query(HttpExchange exchange, String key) {
        String q = exchange.getRequestURI().getRawQuery();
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

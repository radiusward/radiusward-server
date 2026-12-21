/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.management.JsonWriter;
import java.time.Instant;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * What a RADIUS server's proxies do now (S13): for each proxy, the virtual servers that use it, its realms with how
 * they are forwarded, its pools, its home servers with their status checks, round trip and counts since the server
 * started, and the realms found in DNS (RFC 7585) as they are kept. Read-only: realms come from the configuration.
 */
final class ProxyReport {

    private ProxyReport() {}

    /**
     * Each proxy of {@code agent} once, keyed by the first virtual server that uses it ({@code default} for
     * default's), as JSON.
     *
     * @param names the virtual servers by index
     */
    static SortedMap<String, String> of(AuthAgent agent, List<VirtualServers.VirtualServer> names) {
        SortedMap<String, String> out = new TreeMap<>();
        if (agent == null) {
            return out;
        }
        Map<Proxy, List<String>> users = new IdentityHashMap<>();
        List<Proxy> order = new ArrayList<>();
        for (VirtualServers.VirtualServer v : names) {
            Proxy p = agent.proxy(v.index());
            if (p == null || !p.config().enabled()) {
                continue;
            }
            if (!users.containsKey(p)) {
                order.add(p);
            }
            users.computeIfAbsent(p, k -> new ArrayList<>()).add(v.name());
        }
        for (Proxy p : order) {
            List<String> by = users.get(p);
            out.put(by.getFirst(), json(p, by));
        }
        return out;
    }

    static String json(Proxy p, List<String> virtualServers) {
        ProxyConfig c = p.config();
        JsonWriter json = new JsonWriter();
        json.array("virtualServers");
        virtualServers.forEach(json::value);
        json.end();
        json.field("timeoutMillis", c.timeout().toMillis())
                .field("retries", c.retries())
                .field("deadAfterMillis", c.deadAfter().toMillis())
                .field("statusIntervalMillis", c.statusInterval().toMillis())
                .field("inner", c.inner())
                .field("unknownRealms", c.refuseUnknownRealms() ? "reject" : "local");
        json.array("localRealms");
        for (byte[] local : c.localRealms()) {
            json.value(new String(local, java.nio.charset.StandardCharsets.UTF_8));
        }
        json.end();
        json.array("realms");
        for (ProxyConfig.Realm r : c.realms()) {
            json.object()
                    .field("name", r.name())
                    .field("discover", r.discover())
                    .field("strip", r.strip());
            if (r.pool() != null) {
                json.field("pool", r.pool());
            }
            json.array("preProxyRemove");
            r.rewrite().preRemove().forEach(json::value);
            json.end();
            if (!r.rewrite().preAdd().isEmpty()) {
                json.field("preProxyAdd", r.rewrite().preAdd());
            }
            json.array("postProxyRemove");
            r.rewrite().postRemove().forEach(json::value);
            json.end().end();
        }
        json.end();
        json.array("pools");
        for (ProxyConfig.Pool pool : new TreeMap<>(c.pools()).values()) {
            json.object().field("name", pool.name()).field("type", pool.loadBalance() ? "load-balance" : "failover");
            json.array("servers");
            pool.servers().forEach(json::value);
            json.end().end();
        }
        json.end();
        json.array("homes");
        for (HomeState h : p.homes()) {
            ProxyConfig.Home home = h.config;
            String name = home.name();
            json.object()
                    .field("name", name)
                    .field("host", home.host())
                    .field("port", home.port())
                    .field("transport", home.transport().name().toLowerCase(java.util.Locale.ROOT))
                    .field("discovered", name.startsWith("discovered:"))
                    .field("coa", home.coa())
                    .field("alive", h.alive)
                    .field("drained", h.drained);
            long rtt = h.roundTripNanos;
            if (rtt > 0) {
                json.field("roundTripMillis", Math.max(1, rtt / 1_000_000));
            }
            long last = h.lastAnswerMillis;
            if (last > 0) {
                json.field("lastAnswer", Instant.ofEpochMilli(last).toString());
            }
            json.object("counts");
            for (Proxy.Counter counter : Proxy.Counter.values()) {
                json.field(counter.name().toLowerCase(java.util.Locale.ROOT), h.counts.get(counter));
            }
            json.end().end();
        }
        json.end();
        json.array("discovered");
        for (DiscoveredRealms.Lookup l : p.discoveredRealms()) {
            json.object()
                    .field("realm", l.realm())
                    .field("keptSeconds", l.keptFor().toSeconds());
            json.array("targets");
            l.targets().forEach(t -> json.value(t.host() + ":" + t.port()));
            json.end().end();
        }
        json.end();
        return json.finish();
    }
}

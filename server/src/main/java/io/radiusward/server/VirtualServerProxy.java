/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A virtual server's proxying (ADR 0074, V2b): its own when it has any {@code virtual-server.<name>.proxy.*},
 * {@code .realm.*}, {@code .pool.*} or {@code .home.*} key, then only those (the same names as without the prefix);
 * else {@code default}'s. Never a mix: a virtual server with realms of its own and no {@code proxy.enabled = true}
 * proxies nothing, whatever {@code default} does.
 */
final class VirtualServerProxy {

    /** The sections of proxying: they are a virtual server's own together or not at all. */
    static final List<String> SECTIONS = List.of("proxy", "realm", "pool", "home");

    private VirtualServerProxy() {}

    /** Whether virtual server {@code name} has proxy settings of its own. */
    static boolean own(Config config, String name) {
        if (VirtualServers.DEFAULT.equals(name)) {
            return false;
        }
        for (String section : SECTIONS) {
            if (!config.names("virtual-server." + name + "." + section).isEmpty()) {
                return true;
            }
        }
        return false;
    }

    /**
     * Every proxy setting of virtual server {@code name} as written ({@code default}'s: the sections at the top), to
     * tell whether a reload changed them (ADR 0078).
     */
    static java.util.SortedMap<String, String> settings(Config config, String name) {
        java.util.SortedMap<String, String> out = new java.util.TreeMap<>();
        String prefix = VirtualServers.DEFAULT.equals(name) ? "" : "virtual-server." + name + ".";
        for (String section : SECTIONS) {
            config.subset(prefix + section + ".").forEach((k, v) -> out.put(section + "." + k, v));
        }
        return out;
    }

    /** The configuration virtual server {@code name} proxies with: its own sections, or {@code config} itself. */
    static Config of(Config config, String name) {
        if (!own(config, name)) {
            return config;
        }
        Config view = config;
        String prefix = "virtual-server." + name + ".";
        for (String section : SECTIONS) {
            view = view.scoped(prefix, section + ".", Set.of());
        }
        return view;
    }

    /**
     * The proxy settings of every virtual server by index, {@code null} where it uses {@code default}'s. Home server
     * names are unique across them, so their metrics never repeat a series; a virtual server's own home servers do
     * not relay CoA yet ({@code home.<id>.coa} is {@code default}'s).
     */
    static ProxyConfig[] from(Config config, VirtualServers servers) {
        ProxyConfig[] byIndex = new ProxyConfig[servers.size()];
        Map<String, String> homes = new HashMap<>();
        for (String id : config.names("home")) {
            homes.put(id, VirtualServers.DEFAULT);
        }
        for (VirtualServers.VirtualServer v : servers.all()) {
            if (v.index() == 0 || !own(config, v.name())) {
                continue;
            }
            ProxyConfig own = ProxyConfig.from(of(config, v.name()));
            for (ProxyConfig.Home home : own.homes().values()) {
                String other = homes.putIfAbsent(home.name(), v.name());
                if (other != null) {
                    throw new ConfigException("virtual-server." + v.name() + ".home." + home.name() + ": the name is"
                            + " already a home server of " + other + "; home server names are unique across virtual"
                            + " servers");
                }
                if (home.relaysCoa()) {
                    throw new ConfigException("virtual-server." + v.name() + ".home." + home.name() + ".coa: CoA from"
                            + " home servers is relayed for default's only for now");
                }
            }
            if (own.enabled() && v.authPort() < 0) {
                throw new ConfigException("virtual-server." + v.name() + ".proxy.enabled: needs server.auth.enabled");
            }
            byIndex[v.index()] = own;
        }
        return byIndex;
    }
}

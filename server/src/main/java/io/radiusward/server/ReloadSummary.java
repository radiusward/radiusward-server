/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * What a reload changed, for its log line and the reload's answer: the virtual servers added, removed and those whose
 * ports moved, and the NAS entries added, removed and changed (address, secret, vendor or virtual server). Nothing
 * changed reads {@code "nothing changed"}.
 */
final class ReloadSummary {

    private ReloadSummary() {}

    /** The changes from {@code before} to {@code after}, each list in name order. */
    static String of(
            VirtualServers before, VirtualServers after, NasRegistry registryBefore, NasRegistry registryAfter) {
        List<String> parts = new ArrayList<>();
        Map<String, VirtualServers.VirtualServer> was = byName(before);
        Map<String, VirtualServers.VirtualServer> is = byName(after);
        List<String> added = new ArrayList<>();
        List<String> moved = new ArrayList<>();
        for (var e : is.entrySet()) {
            VirtualServers.VirtualServer old = was.get(e.getKey());
            if (old == null) {
                added.add(e.getKey());
            } else {
                String ports = movedPorts(old, e.getValue());
                if (!ports.isEmpty()) {
                    moved.add(e.getKey() + " (" + ports + ")");
                }
            }
        }
        List<String> removed =
                was.keySet().stream().filter(n -> !is.containsKey(n)).toList();
        add(parts, "virtual servers added", added);
        add(parts, "removed", removed);
        add(parts, "ports moved", moved);

        Map<String, String> nasWas = entries(registryBefore);
        Map<String, String> nasIs = entries(registryAfter);
        List<String> nasAdded = new ArrayList<>();
        List<String> nasChanged = new ArrayList<>();
        nasIs.forEach((name, print) -> {
            String old = nasWas.get(name);
            if (old == null) {
                nasAdded.add(name);
            } else if (!old.equals(print)) {
                nasChanged.add(name);
            }
        });
        add(parts, "NAS entries added", nasAdded);
        add(
                parts,
                "NAS entries removed",
                nasWas.keySet().stream().filter(n -> !nasIs.containsKey(n)).toList());
        add(parts, "NAS entries changed", nasChanged);
        return parts.isEmpty() ? "nothing changed" : String.join("; ", parts);
    }

    private static void add(List<String> parts, String what, List<String> names) {
        if (!names.isEmpty()) {
            parts.add(what + ": " + String.join(", ", names));
        }
    }

    private static Map<String, VirtualServers.VirtualServer> byName(VirtualServers servers) {
        Map<String, VirtualServers.VirtualServer> out = new TreeMap<>();
        if (servers != null) {
            for (VirtualServers.VirtualServer v : servers.all()) {
                if (v != null) {
                    out.put(v.name(), v);
                }
            }
        }
        return out;
    }

    /** {@code "auth 1812→21812, radsec 2083→off"}: the ports of {@code old} that {@code now} changed. */
    private static String movedPorts(VirtualServers.VirtualServer old, VirtualServers.VirtualServer now) {
        List<String> out = new ArrayList<>();
        for (PortKind kind : PortKind.values()) {
            int a = old.port(kind);
            int b = now.port(kind);
            if (a != b || !Objects.equals(old.host(), now.host()) && (a >= 0 || b >= 0)) {
                out.add(kind.key + " " + shown(old.host(), a) + "→" + shown(now.host(), b));
            }
        }
        return String.join(", ", out);
    }

    private static String shown(String host, int port) {
        return port < 0 ? "off" : (host == null ? "" : host + ":") + port;
    }

    /** Each NAS entry by name, with what a reload can change about it: compared only, never shown. */
    private static Map<String, String> entries(NasRegistry registry) {
        Map<String, String> out = new TreeMap<>();
        if (registry != null) {
            for (NasClient c : registry.clients()) {
                out.put(
                        c.name(),
                        c.network() + "/" + c.prefixLength() + "|" + Arrays.toString(c.network6()) + "|"
                                + java.util.HexFormat.of().formatHex(c.secret()) + "|" + c.vendor() + "|"
                                + registry.virtualServerOf(c));
            }
        }
        return out;
    }
}

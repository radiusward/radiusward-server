/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.management.JsonWriter;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * What a RADIUS server has loaded, as JSON reports for the other servers and the console to compare (ADR 0080): its
 * TACACS+ rules file (rule count, SHA-256, when loaded, the last change refused and why) and its NAS entries (how
 * many, a checksum, since when). Every server writes its own to the configuration database; {@code GET /loaded} puts
 * them side by side and says whether they are the same everywhere.
 */
final class LoadedReport {

    /** The NAS entries' checksum and since when this server has had them. */
    private String nasSha256;

    private long nasSinceMillis;

    /**
     * The reports of a server running {@code running} with the TACACS+ rules {@code tacacs} ({@code null}: no rules
     * file), by what they are about: {@code tacacs}, {@code nas}.
     */
    synchronized SortedMap<String, String> of(Config running, TacacsRulesFile.Status tacacs, long nowMillis) {
        SortedMap<String, String> out = new TreeMap<>();
        if (tacacs != null) {
            out.put("tacacs", tacacs(tacacs));
        }
        if (running != null) {
            SortedMap<String, String> nas = nasSettings(running);
            String sha = TacacsRulesFile.sha256(canonical(nas).getBytes(StandardCharsets.UTF_8));
            if (!sha.equals(nasSha256)) {
                nasSha256 = sha;
                nasSinceMillis = nowMillis;
            }
            out.put(
                    "nas",
                    new JsonWriter()
                            .field("entries", running.names("nas").size())
                            .field("sha256", nasSha256)
                            .field("since", Instant.ofEpochMilli(nasSinceMillis).toString())
                            .finish());
        }
        return out;
    }

    static String tacacs(TacacsRulesFile.Status s) {
        JsonWriter json = new JsonWriter()
                .field("path", s.path())
                .field("rules", s.rules())
                .field("sha256", s.sha256())
                .field("loadedAt", Instant.ofEpochMilli(s.loadedAtMillis()).toString());
        if (s.refused() != null) {
            json.field("refused", s.refused())
                    .field(
                            "refusedAt",
                            Instant.ofEpochMilli(s.refusedAtMillis()).toString());
        }
        return json.finish();
    }

    /**
     * Every NAS entry setting but its secrets ({@code nas.<name>.<key>} as configured, from the file and the database):
     * a secret's value never leaves the server, not even hashed, so a secret that differs between servers does not
     * show here.
     */
    static SortedMap<String, String> nasSettings(Config running) {
        SortedMap<String, String> out = new TreeMap<>();
        for (Map.Entry<String, String> e : running.subset("nas").entrySet()) {
            int dot = e.getKey().indexOf('.');
            String key = dot < 0 ? "" : e.getKey().substring(dot + 1);
            if (!ConfigRowProperties.secretSetting(key)) {
                out.put(e.getKey(), e.getValue());
            }
        }
        return out;
    }

    /** One line per setting, in key order: the same settings give the same text on every server. */
    static String canonical(SortedMap<String, String> settings) {
        StringBuilder b = new StringBuilder();
        settings.forEach((k, v) -> b.append(k).append('=').append(v).append('\n'));
        return b.toString();
    }
}

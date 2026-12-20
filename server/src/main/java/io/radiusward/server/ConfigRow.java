/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.time.Instant;
import java.util.Map;

/**
 * One row of the configuration database: a virtual server (ADR 0074) or a NAS entry (ADR 0075). Its name, its settings
 * (keys without the {@code virtual-server.<name>.} or {@code nas.<name>.} prefix), its version; a virtual server's
 * catch-all (V6b) has its sealed secret and, during a rotation, the previous one with its end; a NAS entry has its
 * sealed secrets by key ({@code secret}, {@code tacacs.key}, …). Sealed values are base64, so rows compare by value.
 */
record ConfigRow(
        String name,
        Map<String, String> settings,
        long version,
        String problem,
        String secret,
        String previous,
        Instant previousUntil,
        Kind kind,
        Map<String, String> secrets) {

    /** What a row is. */
    enum Kind {
        VIRTUAL_SERVER,
        NAS
    }

    ConfigRow {
        settings = Map.copyOf(settings);
        secrets = secrets == null ? Map.of() : Map.copyOf(secrets);
    }

    ConfigRow(
            String name,
            Map<String, String> settings,
            long version,
            String problem,
            String secret,
            String previous,
            Instant previousUntil) {
        this(name, settings, version, problem, secret, previous, previousUntil, Kind.VIRTUAL_SERVER, Map.of());
    }

    ConfigRow(String name, Map<String, String> settings, long version, String problem) {
        this(name, settings, version, problem, null, null, null);
    }

    ConfigRow(String name, Map<String, String> settings, long version) {
        this(name, settings, version, null);
    }

    /** This virtual server's row with its sealed secret settings by key (V6e). */
    ConfigRow withSecrets(Map<String, String> sealed) {
        return new ConfigRow(name, settings, version, problem, secret, previous, previousUntil, kind, sealed);
    }

    /** A NAS entry's row, with its sealed secrets by key. */
    static ConfigRow nas(
            String name, Map<String, String> settings, long version, String problem, Map<String, String> secrets) {
        return new ConfigRow(name, settings, version, problem, null, null, null, Kind.NAS, secrets);
    }

    /** The key prefix of a NAS row's name among the rows: names of the two kinds never meet ({@code :} is in neither). */
    static final String NAS_KEY = "nas:";

    /** The row's key among all rows: a virtual server's name, or {@code nas:} and a NAS entry's. */
    String key() {
        return kind == Kind.NAS ? NAS_KEY + name : name;
    }

    boolean isNas() {
        return kind == Kind.NAS;
    }

    /** Never the sealed secrets: they stay out of logs even sealed. */
    @Override
    public String toString() {
        return "ConfigRow[" + (isNas() ? "nas " : "") + name + ", version " + version + ", " + settings.keySet()
                + (secrets.isEmpty() ? "" : ", secrets " + secrets.keySet()) + "]";
    }
}

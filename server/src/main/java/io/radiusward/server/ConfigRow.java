/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.time.Instant;
import java.util.Map;

/**
 * One row: its name, its settings (keys without the {@code virtual-server.<name>.} prefix), its version; with a
 * catch-all (V6b), its sealed secret and, during a rotation, the previous one with its end (base64, so the row
 * compares by value).
 */
record ConfigRow(
        String name,
        Map<String, String> settings,
        long version,
        String problem,
        String secret,
        String previous,
        Instant previousUntil) {

    ConfigRow {
        settings = Map.copyOf(settings);
    }

    ConfigRow(String name, Map<String, String> settings, long version, String problem) {
        this(name, settings, version, problem, null, null, null);
    }

    ConfigRow(String name, Map<String, String> settings, long version) {
        this(name, settings, version, null);
    }

    /** Never the sealed secrets: they stay out of logs even sealed. */
    @Override
    public String toString() {
        return "ConfigRow[" + name + ", version " + version + ", " + settings.keySet() + "]";
    }
}

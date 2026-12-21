/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;

/**
 * The settings read at start only: {@code default}'s listeners and pools and which transports run (ADR 0074). A reload
 * that changes one is refused rather than reporting success and going on with the old value until a restart, when the
 * new one might not even start. Proxy settings are reloaded (ADR 0078), apart from the CoA relay's listener.
 */
final class RestartOnly {

    /** {@code default}'s address, ports and pools, and the transports: their agents and listeners exist from start. */
    static final List<String> KEYS = List.of(
            "server.listen.host",
            "server.listen.port",
            "server.auth.enabled",
            "server.auth.port",
            "radsec.enabled",
            "radsec.port",
            "radsec.connections",
            "radsec.dtls.enabled",
            "radsec.dtls.port",
            "radsec.dtls.associations",
            "radius.tcp.enabled",
            "radius.tcp.auth.port",
            "radius.tcp.acct.port",
            "tacacs.enabled",
            "tacacs.tls.port",
            "tacacs.plain.port",
            "tacacs.connections");

    private final Map<String, String> values;

    private RestartOnly(Map<String, String> values) {
        this.values = values;
    }

    /** What {@code config} sets of them, as the server starts with it. */
    static RestartOnly of(Config config) {
        Map<String, String> values = new TreeMap<>();
        for (String key : KEYS) {
            values.put(key, value(config, key));
        }
        return new RestartOnly(values);
    }

    /**
     * Refuses {@code raw} when it changes one of these settings; {@code existing} are the virtual servers kept by the
     * reload.
     */
    void check(Config raw, Iterable<String> existing) {
        for (String key : KEYS) {
            String now = value(raw, key);
            if (!Objects.equals(values.get(key), now)) {
                throw new ConfigException(key + ": changes with a restart, as it is read at start (running: "
                        + shown(values.get(key)) + ", reloaded: " + shown(now) + "); nothing was reloaded");
            }
        }
    }

    private static String value(Config config, String key) {
        return config.has(key) ? config.string(key).trim() : null;
    }

    private static String shown(String value) {
        return value == null ? "not set" : value;
    }
}

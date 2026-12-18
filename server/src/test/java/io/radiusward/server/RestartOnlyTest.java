/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.common.config.Config;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Settings read at start only: a reload that changes one is refused, not accepted and ignored until a restart. */
class RestartOnlyTest {

    private static final Map<String, String> START = Map.of(
            "server.listen.port", "1813",
            "radsec.enabled", "true",
            "radsec.connections", "256",
            "virtual-server.harbour.accounting.port", "21813",
            "virtual-server.harbour.realm.guests.home", "upstream",
            "virtual-server.harbour.home.upstream.address", "192.0.2.1");

    private static Config with(String... keys) {
        Map<String, String> settings = new HashMap<>(START);
        for (int i = 0; i < keys.length; i += 2) {
            if (keys[i + 1] == null) {
                settings.remove(keys[i]);
            } else {
                settings.put(keys[i], keys[i + 1]);
            }
        }
        return Config.of(settings);
    }

    private final RestartOnly start = RestartOnly.of(Config.of(START));

    @Test
    void aReloadThatChangesNoneOfThemPasses() {
        start.check(
                with("nas.hotel.address", "10.0.0.1", "virtual-server.harbour.auth.reject.delay", "0s"),
                List.of("harbour"));
        assertThat(start).isNotNull();
    }

    @Test
    void aTransportDefaultsPortsAndPoolsChangeWithARestart() {
        assertThatThrownBy(() -> start.check(with("radius.tcp.enabled", "true"), List.of("harbour")))
                .hasMessageContaining("radius.tcp.enabled: changes with a restart")
                .hasMessageContaining("running: not set, reloaded: true");
        assertThatThrownBy(() -> start.check(with("radsec.enabled", null), List.of("harbour")))
                .hasMessageContaining("radsec.enabled: changes with a restart");
        assertThatThrownBy(() -> start.check(with("server.listen.port", "1814"), List.of("harbour")))
                .hasMessageContaining("server.listen.port: changes with a restart");
        assertThatThrownBy(() -> start.check(with("radsec.connections", "128"), List.of("harbour")))
                .hasMessageContaining("radsec.connections: changes with a restart");
    }

    @Test
    void anExistingVirtualServersProxySettingsChangeWithARestart() {
        assertThatThrownBy(() -> start.check(
                        with("virtual-server.harbour.home.upstream.address", "192.0.2.2"), List.of("harbour")))
                .hasMessageContaining("virtual-server.harbour.proxy: a virtual server's proxy settings");
        assertThatThrownBy(() -> start.check(
                        with(
                                "virtual-server.harbour.realm.guests.home",
                                null,
                                "virtual-server.harbour.home.upstream.address",
                                null),
                        List.of("harbour")))
                .as("taken away too")
                .hasMessageContaining("change with a restart");
        start.check(
                with(
                        "virtual-server.marina.accounting.port",
                        "21823",
                        "virtual-server.marina.home.x.address",
                        "192.0.2.9"),
                List.of("harbour")); // marina is new: whether it may bring a proxy is decided elsewhere
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** What a reload's log line and answer say changed. */
class ReloadSummaryTest {

    private static final Map<String, String> START = Map.of(
            "virtual-server.harbour.accounting.port", "21813",
            "virtual-server.harbour.auth.port", "21812",
            "virtual-server.marina.accounting.port", "22813",
            "virtual-server.marina.auth.port", "22812",
            "nas.hotel.address", "10.0.0.0/24",
            "nas.hotel.secret", "hotel-secret",
            "nas.hotel.virtual-server", "harbour",
            "nas.pier.address", "10.0.1.1",
            "nas.pier.secret", "pier-secret");

    private record Loaded(VirtualServers servers, NasRegistry registry) {}

    private static Loaded load(Loaded previous, String... keys) {
        Map<String, String> settings = new HashMap<>(START);
        for (int i = 0; i < keys.length; i += 2) {
            if (keys[i + 1] == null) {
                settings.remove(keys[i]);
            } else {
                settings.put(keys[i], keys[i + 1]);
            }
        }
        Config config = Config.of(settings);
        VirtualServers servers =
                VirtualServers.from(config, "0.0.0.0", 1813, 1812, previous == null ? null : previous.servers());
        return new Loaded(servers, NasRegistry.configured(config));
    }

    private static String summary(Loaded before, Loaded after) {
        return ReloadSummary.of(before.servers(), after.servers(), before.registry(), after.registry());
    }

    @Test
    void storesAddedRemovedAndReorderedAreNamed() {
        Loaded start = load(null);
        String same = ReloadSummary.of(
                start.servers(), start.servers(), start.registry(), start.registry(), List.of("old"), List.of("old"));
        assertThat(same).isEqualTo("nothing changed");
        assertThat(ReloadSummary.of(
                        start.servers(),
                        start.servers(),
                        start.registry(),
                        start.registry(),
                        List.of("old"),
                        List.of("old", "db")))
                .isEqualTo("stores added: db");
        assertThat(ReloadSummary.of(
                        start.servers(),
                        start.servers(),
                        start.registry(),
                        start.registry(),
                        List.of("old", "db"),
                        List.of("db")))
                .isEqualTo("stores removed: old");
        assertThat(ReloadSummary.of(
                        start.servers(),
                        start.servers(),
                        start.registry(),
                        start.registry(),
                        List.of("old", "db"),
                        List.of("db", "old")))
                .isEqualTo("stores asked in another order: db, old");
        Loaded after = load(start, "nas.pier.secret", "another-secret");
        assertThat(ReloadSummary.of(
                        start.servers(),
                        after.servers(),
                        start.registry(),
                        after.registry(),
                        List.of("old"),
                        List.of("old", "db")))
                .as("beside the NAS entries")
                .isEqualTo("NAS entries changed: pier; stores added: db");
    }

    @Test
    void aReloadOfTheSameSettingsChangesNothing() {
        Loaded start = load(null);
        assertThat(summary(start, load(start))).isEqualTo("nothing changed");
    }

    @Test
    void virtualServersAddedRemovedAndMovedAreNamed() {
        Loaded start = load(null);
        Loaded after = load(
                start,
                "virtual-server.marina.accounting.port",
                null,
                "virtual-server.marina.auth.port",
                null,
                "virtual-server.quay.accounting.port",
                "23813",
                "virtual-server.quay.auth.port",
                "23812",
                "virtual-server.harbour.auth.port",
                "31812",
                "virtual-server.harbour.accounting.port",
                "31813");
        assertThat(summary(start, after))
                .isEqualTo(
                        "virtual servers added: quay; removed: marina;"
                                + " ports moved: harbour (accounting.port 0.0.0.0:21813→0.0.0.0:31813, auth.port 0.0.0.0:21812→0.0.0.0:31812)");
    }

    @Test
    void nasEntriesAddedRemovedAndChangedAreNamedWithoutTheirSecrets() {
        Loaded start = load(null);
        Loaded after = load(
                start,
                "nas.pier.address",
                null,
                "nas.pier.secret",
                null,
                "nas.lobby.address",
                "10.0.2.1",
                "nas.lobby.secret",
                "lobby-secret",
                "nas.hotel.secret",
                "rotated-secret");
        String summary = summary(start, after);
        assertThat(summary)
                .isEqualTo("NAS entries added: lobby; NAS entries removed: pier; NAS entries changed: hotel")
                .doesNotContain("secret-");
        assertThat(summary(start, load(start, "nas.hotel.virtual-server", null)))
                .as("moved to default")
                .isEqualTo("NAS entries changed: hotel");
        assertThat(summary(start, load(start, "nas.hotel.address", "10.0.9.0/24")))
                .isEqualTo("NAS entries changed: hotel");
    }
}

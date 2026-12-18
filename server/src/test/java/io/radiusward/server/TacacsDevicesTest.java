/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** ADR 0074, S4b: the TACACS+ devices by index, kept across reloads; what a reload closes. */
class TacacsDevicesTest {

    private static Map<String, String> settings(String... keys) {
        Map<String, String> settings = new HashMap<>(Map.of(
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.tacacs.plain.port", "0",
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", "local-secret",
                "nas.hotel.address", "10.0.0.0/24",
                "nas.hotel.secret", "hotel-secret",
                "nas.hotel.virtual-server", "harbour"));
        for (int i = 0; i < keys.length; i += 2) {
            settings.put(keys[i], keys[i + 1]);
        }
        return settings;
    }

    private static TacacsDevices devices(Map<String, String> settings, TacacsDevices previous) {
        Config config = Config.of(settings);
        return TacacsDevices.of(NasRegistry.configured(config), TacacsConfig.devices(config), previous);
    }

    @Test
    void devicesAreNumberedWithTheirSettingsAndNasEntry() {
        TacacsDevices d =
                devices(settings("nas.local.tacacs", "true", "nas.hotel.tacacs.key", "hotel-key"), TacacsDevices.NONE);
        assertThat(d.tls()).containsOnlyKeys("local");
        assertThat(d.plain()).containsOnlyKeys("hotel");
        int hotel = d.plain().get("hotel");
        assertThat(d.name(hotel)).isEqualTo("hotel");
        assertThat(new String(d.device(hotel).key(), java.nio.charset.StandardCharsets.UTF_8))
                .isEqualTo("hotel-key");
        assertThat(d.clients[hotel].name()).isEqualTo("hotel");
        assertThat(d.nasId(hotel)).isEqualTo(d.clients[hotel].id());
        assertThat(d.name(99)).isNull();
        assertThat(d.device(-1)).isNull();
    }

    @Test
    void aReloadKeepsIndexesAndNeverGivesARemovedOneAgain() {
        TacacsDevices start = devices(
                settings("nas.local.tacacs.key", "local-key", "nas.hotel.tacacs.key", "hotel-key"), TacacsDevices.NONE);
        int local = start.plain().get("local");
        int hotel = start.plain().get("hotel");

        TacacsDevices withoutHotel = devices(settings("nas.local.tacacs.key", "local-key"), start);
        assertThat(withoutHotel.plain()).containsExactly(Map.entry("local", local));
        assertThat(withoutHotel.name(hotel)).as("removed: nothing at its index").isNull();
        assertThat(withoutHotel.clients[hotel]).isNull();
        assertThat(withoutHotel.closing(start)).containsExactly(hotel);

        TacacsDevices back = devices(
                settings("nas.local.tacacs.key", "local-key", "nas.hotel.tacacs.key", "hotel-key"), withoutHotel);
        assertThat(back.plain().get("hotel"))
                .as("its own index again, never another's")
                .isEqualTo(hotel);
        assertThat(back.size()).isEqualTo(start.size());
    }

    @Test
    void aMovedReaddressedOrChangedDeviceClosesAndAnUnchangedOneDoesNot() {
        Map<String, String> base = settings("nas.local.tacacs.key", "local-key", "nas.hotel.tacacs.key", "hotel-key");
        TacacsDevices start = devices(base, TacacsDevices.NONE);
        int hotel = start.plain().get("hotel");

        assertThat(devices(base, start).closing(start)).as("nothing changed").isEmpty();

        Map<String, String> rekeyed = new HashMap<>(base);
        rekeyed.put("nas.hotel.tacacs.key", "new-hotel-key");
        assertThat(devices(rekeyed, start).closing(start))
                .as("a new key: an open connection would go on with the old one")
                .containsExactly(hotel);

        Map<String, String> moved = new HashMap<>(base);
        moved.remove("nas.hotel.virtual-server");
        assertThat(devices(moved, start).closing(start)).containsExactly(hotel);

        Map<String, String> readdressed = new HashMap<>(base);
        readdressed.put("nas.hotel.address", "10.0.1.0/24");
        assertThat(devices(readdressed, start).closing(start)).containsExactly(hotel);
    }

    @Test
    void aDeviceWithoutANasEntryIsRefused() {
        Config config = Config.of(settings());
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> TacacsDevices.of(
                        NasRegistry.configured(config),
                        Map.of("ghost", new TacacsConfig.Device(true, null, null)),
                        TacacsDevices.NONE))
                .hasMessageContaining("nas.ghost.tacacs: no such NAS entry");
    }
}

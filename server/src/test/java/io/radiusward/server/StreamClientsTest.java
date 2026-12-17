/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** ADR 0074, S4: the stream entries by index, kept across reloads; what a reload closes. */
class StreamClientsTest {

    private static final Map<String, String> BASE = Map.of(
            "virtual-server.harbour.accounting.port", "0",
            "nas.local.address", "127.0.0.1",
            "nas.local.secret", "local-secret",
            "nas.hotel.address", "10.0.0.0/24",
            "nas.hotel.secret", "hotel-secret",
            "nas.hotel.virtual-server", "harbour");

    private static Map<String, String> with(String... keys) {
        Map<String, String> settings = new HashMap<>(BASE);
        settings.put("virtual-server.harbour.radsec.port", "0"); // hotel's transports there
        settings.put("virtual-server.harbour.dtls.port", "0");
        for (int i = 0; i < keys.length; i += 2) {
            settings.put(keys[i], keys[i + 1]);
        }
        return settings;
    }

    private static StreamClients table(Map<String, String> settings, StreamClients previous) {
        Config config = Config.of(settings);
        NasRegistry registry = NasRegistry.configured(config);
        return StreamClients.of(
                registry,
                RadsecConfig.clients(config, "radsec", RadsecConfig.DEFAULT_SECRET),
                RadsecConfig.clients(config, "dtls", RadsecConfig.DEFAULT_DTLS_SECRET),
                config.namesWhere("nas", "tcp"),
                previous);
    }

    @Test
    void eachTransportHasItsIndexAndSecret() {
        StreamClients t = table(
                with("nas.local.radsec", "true", "nas.local.tcp", "true", "nas.hotel.dtls", "true"),
                StreamClients.NONE);
        assertThat(t.radsec()).containsOnlyKeys("local");
        assertThat(t.tcp()).containsOnlyKeys("local");
        assertThat(t.dtls()).containsOnlyKeys("hotel");
        assertThat(t.radsec().get("local")).isNotEqualTo(t.tcp().get("local"));
        assertThat(new String(t.clients[t.radsec().get("local")].secret(), StandardCharsets.UTF_8))
                .isEqualTo("radsec");
        assertThat(new String(t.clients[t.tcp().get("local")].secret(), StandardCharsets.UTF_8))
                .as("plain TCP: the UDP secret")
                .isEqualTo("local-secret");
        assertThat(t.names()).containsExactly("hotel", "local");
    }

    @Test
    void aReloadKeepsIndexesAndNeverGivesARemovedOneAgain() {
        StreamClients start = table(with("nas.local.radsec", "true", "nas.hotel.radsec", "true"), StreamClients.NONE);
        int local = start.radsec().get("local");
        int hotel = start.radsec().get("hotel");

        StreamClients withoutHotel = table(with("nas.local.radsec", "true", "nas.local.tcp", "true"), start);
        assertThat(withoutHotel.radsec()).containsExactly(Map.entry("local", local));
        assertThat(withoutHotel.clients[hotel])
                .as("removed: no entry at its index")
                .isNull();
        assertThat(withoutHotel.tcp().get("local"))
                .as("new: after every index given")
                .isEqualTo(2);
        assertThat(withoutHotel.closing(start)).containsExactly(hotel);

        StreamClients hotelBack = table(with("nas.local.radsec", "true", "nas.hotel.radsec", "true"), withoutHotel);
        assertThat(hotelBack.radsec().get("hotel"))
                .as("its old index, so nothing under way for the old entry reaches the new one")
                .isEqualTo(hotel);
    }

    @Test
    void aMovedOrRematchedEntryClosesButANewSecretDoesNot() {
        StreamClients start = table(
                with("nas.local.radsec", "true", "nas.hotel.radsec", "true", "nas.hotel.radsec.identity", "hotel-1"),
                StreamClients.NONE);
        int hotel = start.radsec().get("hotel");
        int local = start.radsec().get("local");

        Map<String, String> secret = with(
                "nas.local.radsec", "true",
                "nas.local.radsec.secret", "renewed",
                "nas.hotel.radsec", "true",
                "nas.hotel.radsec.identity", "hotel-1");
        StreamClients renewed = table(secret, start);
        assertThat(renewed.closing(start))
                .as("a new secret applies to open connections")
                .isEmpty();
        assertThat(new String(renewed.clients[local].secret(), StandardCharsets.UTF_8))
                .isEqualTo("renewed");

        Map<String, String> moved = with("nas.local.radsec", "true", "nas.hotel.radsec", "true");
        moved.put("nas.hotel.radsec.identity", "hotel-1");
        moved.remove("nas.hotel.virtual-server");
        assertThat(table(moved, start).closing(start)).as("to default: rebinds").containsExactly(hotel);

        Map<String, String> readdressed =
                with("nas.local.radsec", "true", "nas.hotel.radsec", "true", "nas.hotel.radsec.identity", "hotel-1");
        readdressed.put("nas.hotel.address", "10.0.1.0/24");
        assertThat(table(readdressed, start).closing(start)).containsExactly(hotel);

        Map<String, String> reidentified =
                with("nas.local.radsec", "true", "nas.hotel.radsec", "true", "nas.hotel.radsec.identity", "hotel-2");
        assertThat(table(reidentified, start).closing(start)).containsExactly(hotel);
    }

    @Test
    void anUnknownEntryIsRefused() {
        Config config = Config.of(BASE);
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> StreamClients.of(
                        NasRegistry.configured(config),
                        Map.of("ghost", new RadsecConfig.Client(new byte[] {1}, null)),
                        Map.of(),
                        Set.of(),
                        StreamClients.NONE))
                .hasMessageContaining("nas.ghost.radsec: no such NAS entry");
    }
}

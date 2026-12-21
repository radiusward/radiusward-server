/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** A configuration database row as the file's keys, a catch-all as its NAS entry (ADR 0074, V6a, V6b). */
class ConfigRowPropertiesTest {

    private final SecretSeal seal = new SecretSeal(new byte[32]);
    private final ConfigRowProperties rows = new ConfigRowProperties(seal);
    private final Config file = Config.of(Map.of("nas.local.address", "127.0.0.1"));

    private String sealed(String name, String secret) {
        return Base64.getEncoder().encodeToString(seal.seal(name, secret));
    }

    @Test
    void settingsBecomeTheVirtualServersKeys() {
        assertThat(rows.of(new ConfigRow("harbour", Map.of("accounting.port", "21813"), 1), file))
                .containsExactly(Map.entry("virtual-server.harbour.accounting.port", "21813"));
    }

    @Test
    void aCatchAllBecomesItsNasEntryWithItsSecretOpenedAndTheOverlapWhileItLasts() {
        Instant later = Instant.now().plusSeconds(3600);
        ConfigRow row = new ConfigRow(
                "harbour",
                Map.of(
                        "accounting.port", "21813",
                        "catch-all.address", "10.1.0.0/16",
                        "catch-all.identity", "harbour-aps",
                        "catch-all.vendor", "cisco",
                        "catch-all.unknown", "refuse"),
                3,
                null,
                sealed("harbour", "current-secret"),
                sealed("harbour", "previous-secret"),
                later);
        assertThat(rows.of(row, file))
                .containsEntry("nas.harbour-catch-all.address", "10.1.0.0/16")
                .containsEntry("nas.harbour-catch-all.secret", "current-secret")
                .containsEntry("nas.harbour-catch-all.virtual-server", "harbour")
                .containsEntry("nas.harbour-catch-all.message-authenticator", "required")
                .containsEntry("nas.harbour-catch-all.identity", "harbour-aps")
                .containsEntry("nas.harbour-catch-all.vendor", "cisco")
                .containsEntry("nas.harbour-catch-all.devices.unknown", "refuse")
                .containsEntry("nas.harbour-catch-all.secret.previous", "previous-secret")
                .containsEntry("nas.harbour-catch-all.secret.previous.until", later.toString())
                .doesNotContainKey("virtual-server.harbour.catch-all.address");

        ConfigRow ended = new ConfigRow(
                "harbour",
                Map.of("accounting.port", "21813", "catch-all.address", "10.1.0.0/16"),
                4,
                null,
                sealed("harbour", "current-secret"),
                sealed("harbour", "previous-secret"),
                Instant.now().minusSeconds(1));
        assertThat(rows.of(ended, file)).as("overlap over").doesNotContainKey("nas.harbour-catch-all.secret.previous");
    }

    @Test
    void aCatchAllThatIsUnsafeOrCannotOpenIsRefused() {
        String secret = sealed("harbour", "s");
        refused(row(Map.of("catch-all.address", "10.1.0.0/16", "catch-all.port", "1"), secret), "unknown; a catch-all");
        refused(row(Map.of("catch-all.identity", "aps"), secret), "address: required, the source addresses");
        refused(row(Map.of("catch-all.address", "0.0.0.0/0"), secret), "is every address");
        refused(row(Map.of("catch-all.address", "10.1.0.0/16"), null), "no secret yet");
        refused(row(Map.of("api.token", "a-token-of-sixteen"), null), "api.token: set in the configuration file");
        refused(
                new ConfigRow(
                        "harbour",
                        Map.of("radsec.port", "22084", "catch-all.address", "10.1.0.0/16"),
                        1,
                        null,
                        secret,
                        null,
                        null),
                "a catch-all is RADIUS over UDP: needs virtual-server.harbour.accounting.port");
        assertThatThrownBy(() ->
                        new ConfigRowProperties(null).of(row(Map.of("catch-all.address", "10.1.0.0/16"), secret), file))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("needs config.secrets.key-file");
        Config named = Config.of(Map.of("nas.harbour-catch-all.address", "10.0.0.1"));
        assertThatThrownBy(() -> rows.of(row(Map.of("catch-all.address", "10.1.0.0/16"), secret), named))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("has a NAS entry harbour-catch-all already");
    }

    @Test
    void aMessageIsTracedToTheRowItNames() {
        Set<String> names = Set.of("harbour", "marina");
        assertThat(ConfigRowProperties.rowOf("virtual-server.marina.auth.port: taken", names))
                .isEqualTo("marina");
        assertThat(ConfigRowProperties.rowOf("virtual-server.harbour: unknown", names))
                .isEqualTo("harbour");
        assertThat(ConfigRowProperties.rowOf("nas.harbour-catch-all.address: bad", names))
                .isEqualTo("harbour");
        assertThat(ConfigRowProperties.rowOf("server.listen.port: taken", names))
                .isNull();
        assertThat(ConfigRowProperties.rowOf(null, names)).isNull();
    }

    private static ConfigRow row(Map<String, String> settings, String secret) {
        java.util.Map<String, String> all = new java.util.HashMap<>(settings);
        all.put("accounting.port", "21813");
        return new ConfigRow("harbour", all, 1, null, secret, null, null);
    }

    private void refused(ConfigRow row, String says) {
        assertThatThrownBy(() -> rows.of(row, file))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining(says);
    }
}

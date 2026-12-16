/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** ADR 0074, V6b: secrets sealed with AES-256-GCM, bound to their virtual server, under a key only servers hold. */
class SecretSealTest {

    @TempDir
    Path dir;

    private static SecretSeal seal(int fill) {
        byte[] key = new byte[32];
        java.util.Arrays.fill(key, (byte) fill);
        return new SecretSeal(key);
    }

    @Test
    void aSealedSecretOpensOnlyForItsVirtualServerAndItsKey() {
        SecretSeal seal = seal(1);
        byte[] sealed = seal.seal("harbour", "s3cret-value");
        assertThat(new String(sealed, StandardCharsets.ISO_8859_1)).doesNotContain("s3cret-value");
        assertThat(sealed[0]).as("version").isEqualTo((byte) 1);
        assertThat(seal.open("harbour", sealed)).isEqualTo("s3cret-value");
        assertThat(seal.seal("harbour", "s3cret-value"))
                .as("a new nonce every time")
                .isNotEqualTo(sealed);
        assertThatThrownBy(() -> seal.open("marina", sealed))
                .as("moved to another row")
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("does not open");
        assertThatThrownBy(() -> seal(2).open("harbour", sealed)).hasMessageContaining("another key");
        assertThatThrownBy(() -> seal.open("harbour", new byte[] {1, 2, 3})).hasMessageContaining("not a sealed");
        assertThatThrownBy(() -> new SecretSeal(new byte[16])).hasMessageContaining("32 bytes");
    }

    @Test
    void theKeyFileHoldsThirtyTwoBytesAsBase64OrHex() throws Exception {
        assertThat(SecretSeal.from(Config.of(Map.of())))
                .as("no setting, no catch-alls")
                .isNull();
        Path base64 = Files.writeString(
                dir.resolve("b64"), java.util.Base64.getEncoder().encodeToString(new byte[32]));
        Path hex = Files.writeString(dir.resolve("hex"), "00".repeat(32) + "\n");
        byte[] sealed = SecretSeal.from(Config.of(Map.of("config.secrets.key-file", base64.toString())))
                .seal("h", "x");
        assertThat(SecretSeal.from(Config.of(Map.of("config.secrets.key-file", hex.toString())))
                        .open("h", sealed))
                .as("the same key either way")
                .isEqualTo("x");
        Path shortKey = Files.writeString(dir.resolve("short"), "c2hvcnQ=");
        assertThatThrownBy(() -> SecretSeal.from(Config.of(Map.of("config.secrets.key-file", shortKey.toString()))))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("config.secrets.key-file: 32 bytes expected");
        assertThatThrownBy(() -> SecretSeal.from(Config.of(
                        Map.of("config.secrets.key-file", dir.resolve("none").toString()))))
                .hasMessageContaining("config.secrets.key-file: cannot read");
        assertThat(SecretSeal.newSecret())
                .hasSize(32)
                .matches("[A-Za-z0-9_-]{32}")
                .isNotEqualTo(SecretSeal.newSecret());
    }
}

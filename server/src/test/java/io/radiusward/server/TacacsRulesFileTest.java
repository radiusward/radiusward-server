/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.common.config.ConfigException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code tacacs.rules} read again when it changes; a broken change keeps the rules in use. */
class TacacsRulesFileTest {

    @Test
    void aChangeIsReadAndABrokenOneKeepsTheRulesInUse(@TempDir Path dir) throws Exception {
        Path file = Files.writeString(dir.resolve("tacacs.rules"), "alice priv-lvl=1\n");
        long[] clock = {1_000};
        TacacsRulesFile rules = new TacacsRulesFile(file, Duration.ofSeconds(5), d -> true, () -> clock[0]);
        assertThat(rules.current().size()).isEqualTo(1);

        Files.writeString(file, "alice priv-lvl=1\nbob priv-lvl=1\n");
        Files.setLastModifiedTime(file, FileTime.fromMillis(System.currentTimeMillis() + 10_000));
        assertThat(rules.current().size()).as("not checked before the interval").isEqualTo(1);
        clock[0] += 5_000;
        assertThat(rules.current().size()).isEqualTo(2);

        Files.writeString(file, "bob color=red\n");
        Files.setLastModifiedTime(file, FileTime.fromMillis(System.currentTimeMillis() + 20_000));
        clock[0] += 5_000;
        assertThat(rules.current().size()).as("the previous rules stay").isEqualTo(2);
    }

    @Test
    void aBrokenFileStopsTheStart(@TempDir Path dir) throws Exception {
        Path file = Files.writeString(dir.resolve("tacacs.rules"), "alice devices=nowhere\n");
        assertThatThrownBy(() -> new TacacsRulesFile(file, Duration.ZERO, d -> false, () -> 0))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("nowhere");
    }

    @Test
    void aZeroIntervalNeverReads(@TempDir Path dir) throws Exception {
        Path file = Files.writeString(dir.resolve("tacacs.rules"), "alice priv-lvl=1\n");
        long[] clock = {0};
        TacacsRulesFile rules = new TacacsRulesFile(file, Duration.ZERO, d -> true, () -> clock[0]);
        Files.writeString(file, "alice priv-lvl=1\nbob priv-lvl=1\n");
        Files.setLastModifiedTime(file, FileTime.fromMillis(System.currentTimeMillis() + 10_000));
        clock[0] += 60_000;
        assertThat(rules.current().size()).isEqualTo(1);
    }
}

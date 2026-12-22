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
        assertThat(rules.text()).as("the text in use, not the file's newer one").isEqualTo("alice priv-lvl=1\n");
        String before = rules.status().sha256();
        clock[0] += 5_000;
        assertThat(rules.current().size()).isEqualTo(2);
        assertThat(rules.text()).as("a loaded change: its text").isEqualTo("alice priv-lvl=1\nbob priv-lvl=1\n");
        assertThat(rules.status().sha256())
                .isEqualTo(TacacsRulesFile.sha256(
                        "alice priv-lvl=1\nbob priv-lvl=1\n".getBytes(java.nio.charset.StandardCharsets.UTF_8)))
                .isNotEqualTo(before);
        assertThat(rules.status().rules()).isEqualTo(2);

        Files.writeString(file, "bob color=red\n");
        Files.setLastModifiedTime(file, FileTime.fromMillis(System.currentTimeMillis() + 20_000));
        clock[0] += 5_000;
        assertThat(rules.current().size()).as("the previous rules stay").isEqualTo(2);
        assertThat(rules.text()).as("nor a refused change's text").isEqualTo("alice priv-lvl=1\nbob priv-lvl=1\n");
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

    @Test
    void itsStatusSaysWhatRunsAndWhyAChangeWasRefusedUntilOneLoads(@TempDir Path dir) throws Exception { // ADR 0080
        String first = "alice priv-lvl=1\n";
        Path file = Files.writeString(dir.resolve("tacacs.rules"), first);
        long[] clock = {1_000};
        TacacsRulesFile rules = new TacacsRulesFile(file, Duration.ofSeconds(5), d -> true, () -> clock[0]);
        TacacsRulesFile.Status s = rules.status();
        assertThat(s.path()).isEqualTo(file.toString());
        assertThat(s.rules()).isEqualTo(1);
        assertThat(s.sha256())
                .isEqualTo(TacacsRulesFile.sha256(first.getBytes(java.nio.charset.StandardCharsets.UTF_8)))
                .hasSize(64);
        assertThat(s.loadedAtMillis()).isEqualTo(1_000);
        assertThat(s.refused()).isNull();

        Files.writeString(file, "alice priv-lvl=1\nbob color=red\n");
        Files.setLastModifiedTime(file, FileTime.fromMillis(System.currentTimeMillis() + 10_000));
        clock[0] += 5_000;
        rules.current();
        TacacsRulesFile.Status refused = rules.status();
        assertThat(refused.refused()).as("why, with its line").contains("line 2");
        assertThat(refused.refusedAtMillis()).isEqualTo(6_000);
        assertThat(refused.sha256()).as("what runs is unchanged").isEqualTo(s.sha256());
        assertThat(refused.loadedAtMillis()).isEqualTo(1_000);

        Files.writeString(file, "alice priv-lvl=1\nbob priv-lvl=1\n");
        Files.setLastModifiedTime(file, FileTime.fromMillis(System.currentTimeMillis() + 20_000));
        clock[0] += 5_000;
        rules.current();
        TacacsRulesFile.Status fixed = rules.status();
        assertThat(fixed.refused()).as("a change that loads clears it").isNull();
        assertThat(fixed.rules()).isEqualTo(2);
        assertThat(fixed.sha256()).isNotEqualTo(s.sha256());
        assertThat(fixed.loadedAtMillis()).isEqualTo(11_000);
    }

    @Test
    void aReloadOfTheConfigurationReportsItsRefusalAndWhatItLoaded(@TempDir Path dir) throws Exception {
        Path file = Files.writeString(dir.resolve("tacacs.rules"), "alice priv-lvl=1\n");
        long[] clock = {1_000};
        TacacsRulesFile rules = new TacacsRulesFile(file, Duration.ZERO, d -> true, () -> clock[0]);
        Files.writeString(file, "alice devices=nowhere\n");
        clock[0] = 2_000;
        assertThatThrownBy(() -> rules.read(d -> false)).isInstanceOf(ConfigException.class);
        assertThat(rules.status().refused()).contains("nowhere");
        assertThat(rules.status().refusedAtMillis()).isEqualTo(2_000);

        Files.writeString(file, "alice priv-lvl=1\nbob priv-lvl=1\n");
        clock[0] = 3_000;
        TacacsRules next = rules.read(d -> true);
        assertThat(rules.status().rules()).as("read, not yet used").isEqualTo(1);
        rules.use(next);
        assertThat(rules.status().rules()).isEqualTo(2);
        assertThat(rules.status().loadedAtMillis()).isEqualTo(3_000);
        assertThat(rules.status().refused()).isNull();
    }
}

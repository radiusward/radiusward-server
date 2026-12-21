/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.testing.TestPki;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Stored certificates as files, and {@code db:<name>} in TLS settings resolved to them (ADR 0076, C2). */
class StoredCertificateFilesTest {

    @TempDir
    Path dir;

    private final SecretSeal seal = new SecretSeal(new byte[32]);
    private StoredCertificateFiles files;
    private ConfigStore.StoredCertificate lounge;
    private ConfigStore.StoredCertificate devices;

    @BeforeEach
    void stored() throws Exception {
        TestPki pki = new TestPki(dir, "airport");
        String key = Files.readString(pki.serverKey);
        lounge = new ConfigStore.StoredCertificate(
                "lounge",
                "server",
                Files.readString(pki.serverPem),
                seal.seal(ConfigWrites.certificateBinding("lounge"), key),
                3,
                Instant.now(),
                "test");
        devices = new ConfigStore.StoredCertificate(
                "devices", "ca", Files.readString(pki.caPem), null, 4, Instant.now(), "test");
        files = new StoredCertificateFiles(dir.resolve("stored"), seal);
        assertThat(files.update(List.of(lounge, devices))).isTrue();
        assertThat(Files.readString(files.key("lounge"))).isEqualTo(key);
        assertThat(files.update(List.of(lounge, devices))).as("nothing changed").isFalse();
    }

    @Test
    void aSettingNamingOneReadsItsFilesAndItsKeyComesWithIt() {
        Config resolved = files.resolve(Config.of(Map.of(
                "virtual-server.lounge.radsec.certificate", "db:lounge",
                "virtual-server.lounge.radsec.ca", "db:devices",
                "auth.eap.tls.ca", "db:devices")));
        assertThat(resolved.string("virtual-server.lounge.radsec.certificate"))
                .isEqualTo(files.chain("lounge").toString());
        assertThat(resolved.string("virtual-server.lounge.radsec.key"))
                .isEqualTo(files.key("lounge").toString());
        assertThat(resolved.string("virtual-server.lounge.radsec.ca"))
                .isEqualTo(files.chain("devices").toString());
        assertThat(resolved.string("auth.eap.tls.ca"))
                .as("default's settings too")
                .isEqualTo(files.chain("devices").toString());
        assertThat(StoredCertificateFiles.namedBy(
                        Config.of(
                                Map.of("virtual-server.lounge.radsec.ca", "db:devices", "tacacs.tls.ca", "db:devices")),
                        "devices"))
                .containsExactly("tacacs.tls.ca", "virtual-server.lounge.radsec.ca");
    }

    @Test
    void aHomeServersClientCertificateAndCaMayBeStoredOnesToo() { // ADR 0078: realms kept in the database
        Config resolved = files.resolve(Config.of(Map.of(
                "virtual-server.pier.home.rad1.tls.certificate", "db:lounge",
                "virtual-server.pier.home.rad1.tls.ca", "db:devices",
                "virtual-server.pier.home.rad1.address", "rad1.partner.example",
                "home.core.tls.ca", "db:devices",
                "home.core.address", "core.example")));
        assertThat(resolved.string("virtual-server.pier.home.rad1.tls.certificate"))
                .isEqualTo(files.chain("lounge").toString());
        assertThat(resolved.string("virtual-server.pier.home.rad1.tls.key"))
                .as("its key comes with it")
                .isEqualTo(files.key("lounge").toString());
        assertThat(resolved.string("virtual-server.pier.home.rad1.tls.ca"))
                .isEqualTo(files.chain("devices").toString());
        assertThat(resolved.string("home.core.tls.ca"))
                .as("default's home servers too")
                .isEqualTo(files.chain("devices").toString());
        assertThat(StoredCertificateFiles.namedBy(
                        Config.of(Map.of(
                                "virtual-server.pier.home.rad1.tls.ca", "db:devices",
                                "virtual-server.pier.home.rad1.address", "x")),
                        "devices"))
                .containsExactly("virtual-server.pier.home.rad1.tls.ca");
    }

    @Test
    void whatCannotBeResolvedRefusesTheSettingThatNamesIt() {
        assertThatThrownBy(() -> files.resolve(Config.of(Map.of("radsec.certificate", "db:pier"))))
                .isInstanceOf(ConfigException.class)
                .hasMessage("radsec.certificate: no stored certificate pier (/certificates)");
        assertThatThrownBy(() -> files.resolve(Config.of(Map.of("radsec.ca", "db:lounge"))))
                .hasMessage("radsec.ca: lounge is a server certificate; a CA is needed here");
        assertThatThrownBy(() -> files.resolve(Config.of(
                        Map.of("radsec.certificate", "db:lounge", "radsec.key", "/etc/radiusward/tls/radsec.key"))))
                .hasMessageContaining("radsec.key: not with radsec.certificate = db:lounge, whose key is stored");
        assertThatThrownBy(() -> StoredCertificateFiles.noneLeft(Config.of(Map.of("radsec.ca", "db:devices"))))
                .as("without a configuration database")
                .hasMessageContaining("needs a configuration database (config.sql.url)");

        StoredCertificateFiles otherKey = new StoredCertificateFiles(dir.resolve("other"), new SecretSeal(new byte[] {
            1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1
        }));
        otherKey.update(List.of(lounge));
        assertThat(Files.exists(otherKey.key("lounge")))
                .as("a key that does not open is not written")
                .isFalse();
        assertThatThrownBy(() -> otherKey.resolve(Config.of(Map.of("radsec.certificate", "db:lounge"))))
                .hasMessageContaining("cannot be used: its key does not open with config.secrets.key-file");
    }

    @Test
    void aRemovedCertificatesFilesGo() {
        assertThat(files.update(List.of(devices))).isTrue();
        assertThat(Files.exists(files.chain("lounge"))).isFalse();
        assertThat(Files.exists(files.key("lounge"))).isFalse();
        assertThat(Files.exists(files.chain("devices"))).isTrue();
    }
}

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
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code tacacs.*} and {@code nas.<name>.tacacs*} (ADR 0070). */
class TacacsConfigTest {

    @TempDir
    static Path dir;

    static TestPki pki;

    @BeforeAll
    static void certificates() throws Exception {
        pki = new TestPki(dir, "tacacs-config");
    }

    private Map<String, String> base() {
        return new HashMap<>(Map.ofEntries(
                Map.entry("tacacs.enabled", "true"),
                Map.entry("tacacs.tls.certificate", pki.serverPem.toString()),
                Map.entry("tacacs.tls.key", pki.serverKey.toString()),
                Map.entry("tacacs.tls.ca", pki.caPem.toString()),
                Map.entry("nas.core.address", "10.0.0.1"),
                Map.entry("nas.core.tacacs", "true"),
                Map.entry("nas.core.tacacs.identity", "core.corp.test"),
                Map.entry("nas.lab.address", "10.0.0.2"),
                Map.entry("nas.lab.tacacs.key", "lab-key"),
                Map.entry("nas.radius.address", "10.0.0.3"),
                Map.entry("nas.core.secret", "s1"),
                Map.entry("nas.lab.secret", "s2"),
                Map.entry("nas.radius.secret", "s3")));
    }

    @Test
    void offByDefault() {
        assertThat(TacacsConfig.from(Config.of(Map.of()), "0.0.0.0")).isSameAs(TacacsConfig.DISABLED);
    }

    @Test
    void defaultsAndDevices() {
        TacacsConfig c = TacacsConfig.from(Config.of(base()), "0.0.0.0");
        assertThat(c.enabled()).isTrue();
        assertThat(c.tlsPort()).isEqualTo(300);
        assertThat(c.plainPort()).isEqualTo(49);
        assertThat(c.credentials()).isNotNull();
        assertThat(c.connections()).isEqualTo(256);
        assertThat(c.connectionsPerDevice()).isEqualTo(16);
        assertThat(c.maxBody()).isEqualTo(64 * 1024);
        assertThat(c.singleConnect()).isTrue();
        assertThat(c.handshakeTimeout()).isEqualTo(Duration.ofSeconds(10));
        assertThat(c.handshakeThreads()).isEqualTo(2);
        assertThat(c.idleTimeout()).isEqualTo(Duration.ofMinutes(10));
        assertThat(c.accountingPending()).isEqualTo(256);
        assertThat(c.devices()).containsOnlyKeys("core", "lab");
        TacacsConfig.Device core = c.devices().get("core");
        assertThat(core.tls()).isTrue();
        assertThat(core.identity()).isEqualTo("core.corp.test");
        assertThat(core.key()).isNull();
        TacacsConfig.Device lab = c.devices().get("lab");
        assertThat(lab.tls()).isFalse();
        assertThat(lab.key()).isEqualTo("lab-key".getBytes(StandardCharsets.UTF_8));
        assertThat(lab)
                .as("by the key's content")
                .isEqualTo(new TacacsConfig.Device(false, null, "lab-key".getBytes(StandardCharsets.UTF_8)))
                .hasSameHashCodeAs(new TacacsConfig.Device(false, null, "lab-key".getBytes(StandardCharsets.UTF_8)))
                .isNotEqualTo(new TacacsConfig.Device(false, null, "other".getBytes(StandardCharsets.UTF_8)));
        assertThat(lab.toString()).doesNotContain("lab-key").contains("key=set");
        assertThat(core.toString()).contains("identity=core.corp.test", "key=none");
    }

    @Test
    void settings() {
        Map<String, String> m = base();
        m.putAll(Map.of(
                "tacacs.tls.port", "3000",
                "tacacs.plain.port", "4900",
                "tacacs.connections", "8",
                "tacacs.connections.per.device", "2",
                "tacacs.max.body", "1m",
                "tacacs.single.connect", "false",
                "tacacs.handshake.timeout", "3s",
                "tacacs.handshake.threads", "4",
                "tacacs.idle.timeout", "0s"));
        TacacsConfig c = TacacsConfig.from(Config.of(m), "127.0.0.1");
        assertThat(c.host()).isEqualTo("127.0.0.1");
        assertThat(c.tlsPort()).isEqualTo(3000);
        assertThat(c.plainPort()).isEqualTo(4900);
        assertThat(c.connections()).isEqualTo(8);
        assertThat(c.connectionsPerDevice()).isEqualTo(2);
        assertThat(c.maxBody()).isEqualTo(1 << 20);
        assertThat(c.singleConnect()).isFalse();
        assertThat(c.handshakeTimeout()).isEqualTo(Duration.ofSeconds(3));
        assertThat(c.handshakeThreads()).isEqualTo(4);
        assertThat(c.idleTimeout()).isZero();
    }

    @Test
    void theLongestBodyIsBetweenOneKibibyteAndSixteenMebibytes() {
        for (String bad : new String[] {"10", "17m"}) {
            Map<String, String> m = base();
            m.put("tacacs.max.body", bad);
            assertThatThrownBy(() -> TacacsConfig.from(Config.of(m), "0.0.0.0"))
                    .isInstanceOf(ConfigException.class)
                    .hasMessageContaining("tacacs.max.body: between 1k and 16m, got " + bad);
        }
        Map<String, String> m = base();
        m.put("tacacs.max.body", "16m");
        assertThat(TacacsConfig.from(Config.of(m), "0.0.0.0").maxBody()).isEqualTo(16 << 20);
    }

    @Test
    void onlyTheListenersTheDevicesNeed() {
        Map<String, String> plainOnly = base();
        plainOnly.remove("nas.core.tacacs");
        plainOnly.remove("nas.core.tacacs.identity");
        plainOnly.remove("tacacs.tls.ca");
        TacacsConfig c = TacacsConfig.from(Config.of(plainOnly), "0.0.0.0");
        assertThat(c.tlsPort()).isEqualTo(-1);
        assertThat(c.credentials()).as("no certificate needed").isNull();
        assertThat(c.plainPort()).isEqualTo(49);

        Map<String, String> tlsOnly = base();
        tlsOnly.remove("nas.lab.tacacs.key");
        c = TacacsConfig.from(Config.of(tlsOnly), "0.0.0.0");
        assertThat(c.tlsPort()).isEqualTo(300);
        assertThat(c.plainPort()).isEqualTo(-1);
    }

    @Test
    void misconfigurationsAreReported() {
        Map<String, String> none = base();
        none.remove("nas.core.tacacs");
        none.remove("nas.core.tacacs.identity");
        none.remove("nas.lab.tacacs.key");
        TacacsConfig noDevices = TacacsConfig.from(Config.of(none), "0.0.0.0");
        assertThat(noDevices.enabled())
                .as("on with no device yet: they may come with a reload")
                .isTrue();
        assertThat(noDevices.tlsPort())
                .as("no device and no port set: nothing to open")
                .isEqualTo(-1);
        assertThat(noDevices.plainPort()).isEqualTo(-1);
        assertThat(TransportWarnings.of(Config.of(none)))
                .containsExactly("tacacs.enabled: no NAS entry may use TACACS+ yet (nas.<name>.tacacs = true for TLS,"
                        + " nas.<name>.tacacs.key for plain); it is on, but nothing can connect until one does");
        Map<String, String> portsSet = new HashMap<>(none);
        portsSet.put("tacacs.tls.port", "3300");
        portsSet.put("tacacs.plain.port", "4949");
        TacacsConfig open = TacacsConfig.from(Config.of(portsSet), "0.0.0.0");
        assertThat(open.tlsPort()).as("set: open for devices a reload adds").isEqualTo(3300);
        assertThat(open.plainPort()).isEqualTo(4949);
        assertThat(open.credentials())
                .as("default's certificate for its TLS port")
                .isNotNull();
        Map<String, String> portNoCa = new HashMap<>(portsSet);
        portNoCa.remove("tacacs.tls.ca");
        assertThat(TacacsConfig.from(Config.of(portNoCa), "0.0.0.0").tlsPort())
                .as("a set TLS port without default's certificate waits for a TLS device, as before (the Compose"
                        + " example sets its ports and has plain devices only)")
                .isEqualTo(-1);

        Map<String, String> noCa = base();
        noCa.remove("tacacs.tls.ca");
        assertThatThrownBy(() -> TacacsConfig.from(Config.of(noCa), "0.0.0.0"))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("tacacs.tls.ca");

        Map<String, String> identityWithoutTls = base();
        identityWithoutTls.put("nas.lab.tacacs.identity", "lab.corp.test");
        assertThatThrownBy(() -> TacacsConfig.from(Config.of(identityWithoutTls), "0.0.0.0"))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("nas.lab.tacacs.identity");

        Map<String, String> badLimit = base();
        badLimit.put("tacacs.connections.per.device", "0");
        assertThatThrownBy(() -> TacacsConfig.from(Config.of(badLimit), "0.0.0.0"))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("tacacs.connections.per.device");
    }

    @Test
    void aDeviceMayBeKnownByItsTacacsCertificateAlone() {
        Map<String, String> m = base();
        m.remove("nas.core.address");
        NasClient core = NasRegistry.from(Config.of(m)).clients().stream()
                .filter(n -> n.name().equals("core"))
                .findFirst()
                .orElseThrow();
        assertThat(core.certificateOnly()).isTrue();
        m.remove("nas.core.tacacs.identity");
        assertThatThrownBy(() -> NasRegistry.from(Config.of(m)))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("tacacs.identity");
    }
}

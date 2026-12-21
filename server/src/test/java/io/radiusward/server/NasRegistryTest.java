/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.common.config.Config;
import java.net.InetAddress;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class NasRegistryTest {

    @Test
    void exactAndCidrLookups() throws Exception {
        NasRegistry registry = NasRegistry.from(Config.of(
                Map.of(
                        "nas.core.address", "10.255.0.1",
                        "nas.core.secret", "${env:CORE}",
                        "nas.core.vendor", "MikroTik",
                        "nas.aps.address", "10.20.0.0/16",
                        "nas.aps.secret", "ap-secret",
                        "nas.aps.message-authenticator", "required",
                        "nas.aps.id", "42"),
                Map.of("CORE", "s3cret")));
        NasClient core = registry.lookup(InetAddress.getByName("10.255.0.1"));
        assertThat(core.name()).isEqualTo("core");
        assertThat(new String(core.secret())).isEqualTo("s3cret");
        assertThat(core.vendor()).isEqualTo("mikrotik");
        assertThat(core.messageAuthenticator()).isEqualTo(NasClient.MessageAuthenticatorPolicy.OPTIONAL);
        assertThat(core.id()).isEqualTo(NasConfig.fnv1a("core"));

        NasClient ap = registry.lookup(InetAddress.getByName("10.20.7.9"));
        assertThat(ap.name()).isEqualTo("aps");
        assertThat(ap.id()).isEqualTo(42);
        assertThat(ap.messageAuthenticator()).isEqualTo(NasClient.MessageAuthenticatorPolicy.REQUIRED);

        assertThat(registry.lookup(InetAddress.getByName("10.21.0.1"))).isNull();
        assertThat(registry.lookup(InetAddress.getByName("::1"))).isNull();
        assertThat(registry.clients()).hasSize(2);
    }

    @Test
    void stableIdsAcrossServers() {
        assertThat(NasConfig.fnv1a("core")).isEqualTo(NasConfig.fnv1a("core"));
        assertThat(NasConfig.fnv1a("core")).isNotEqualTo(NasConfig.fnv1a("edge"));
    }

    @Test
    void configurationErrors() {
        assertThatThrownBy(() -> NasRegistry.from(Config.of(Map.of()))).hasMessageContaining("no NAS configured");
        assertThatThrownBy(() -> NasRegistry.from(Config.of(Map.of("nas.x.address", "10.0.0.1"))))
                .hasMessageContaining("nas.x.secret: required");
        assertThatThrownBy(
                        () -> NasRegistry.from(Config.of(Map.of("nas.x.address", "host.example", "nas.x.secret", "s"))))
                .hasMessageContaining("expected an IPv4 address");
        assertThatThrownBy(
                        () -> NasRegistry.from(Config.of(Map.of("nas.x.address", "10.0.0.0/40", "nas.x.secret", "s"))))
                .hasMessageContaining("invalid prefix length");
        assertThatThrownBy(() -> NasRegistry.from(Config.of(Map.of(
                        "nas.a.address",
                        "10.0.0.1",
                        "nas.a.secret",
                        "s",
                        "nas.b.address",
                        "10.0.0.1",
                        "nas.b.secret",
                        "s"))))
                .hasMessageContaining("duplicate address");
        assertThatThrownBy(() -> NasRegistry.from(Config.of(Map.of(
                        "nas.a.address",
                        "10.0.0.1",
                        "nas.a.secret",
                        "s",
                        "nas.a.id",
                        "5",
                        "nas.b.address",
                        "10.0.0.2",
                        "nas.b.secret",
                        "s",
                        "nas.b.id",
                        "5"))))
                .hasMessageContaining("already used");
    }

    @Test
    void anEntryThatToldDevicesApartByMacMayRefuseTheOnesItHasNotRegistered() throws Exception {
        NasRegistry registry = NasRegistry.from(Config.of(Map.of(
                "nas.hotel.address", "81.2.69.160/29",
                "nas.hotel.secret", "s",
                "nas.hotel.identity", "called-station-id",
                "nas.hotel.devices.unknown", "refuse",
                "nas.core.address", "10.255.0.1",
                "nas.core.secret", "s")));
        assertThat(registry.refusesUnknownDevices(registry.lookup(InetAddress.getByName("81.2.69.161"))))
                .isTrue();
        assertThat(registry.refusesUnknownDevices(registry.lookup(InetAddress.getByName("10.255.0.1"))))
                .isFalse();
        NasRegistry reloaded = NasRegistry.configured(Config.of(Map.of(
                "nas.hotel.address", "81.2.69.160/29",
                "nas.hotel.secret", "s",
                "nas.hotel.identity", "called-station-id")));
        registry.replace(reloaded);
        assertThat(registry.refusesUnknownDevices(registry.lookup(InetAddress.getByName("81.2.69.161"))))
                .as("a reload that allows them again")
                .isFalse();
        assertThatThrownBy(() -> NasRegistry.from(Config.of(Map.of(
                        "nas.core.address", "10.255.0.1",
                        "nas.core.secret", "s",
                        "nas.core.devices.unknown", "refuse"))))
                .isInstanceOf(io.radiusward.common.config.ConfigException.class)
                .hasMessageContaining("nas.core.devices.unknown: refuse needs nas.core.identity");
        assertThatThrownBy(() -> NasRegistry.from(Config.of(Map.of(
                        "nas.hotel.address", "81.2.69.160/29",
                        "nas.hotel.secret", "s",
                        "nas.hotel.identity", "called-station-id",
                        "nas.hotel.devices.unknown", "drop"))))
                .isInstanceOf(io.radiusward.common.config.ConfigException.class)
                .hasMessageContaining("nas.hotel.devices.unknown");
    }

    @Test
    void deviceIdentityBehindNat() throws Exception {
        NasRegistry registry = NasRegistry.from(Config.of(Map.of(
                "nas.cloud.address", "0.0.0.0/0",
                "nas.cloud.secret", "s",
                "nas.cloud.identity", "NAS-Identifier, called-station-id",
                "nas.core.address", "10.255.0.1",
                "nas.core.secret", "s")));
        NasClient core = registry.lookup(InetAddress.getByName("10.255.0.1"));
        assertThat(core.identifiesDevices()).isFalse();
        NasClient cloud = registry.lookup(InetAddress.getByName("198.51.100.7"));
        assertThat(cloud.name()).isEqualTo("cloud");
        assertThat(cloud.identity())
                .containsExactly(NasClient.Identity.NAS_IDENTIFIER, NasClient.Identity.CALLED_STATION_ID);
        assertThat(cloud.identityFingerprint())
                .isNotEqualTo(core.identityFingerprint())
                .isNotEqualTo(NasClient.builder("x", 1)
                        .network(0, 0)
                        .secret(new byte[0])
                        .messageAuthenticator(NasClient.MessageAuthenticatorPolicy.OPTIONAL)
                        .identity(NasClient.Identity.CALLED_STATION_ID, NasClient.Identity.NAS_IDENTIFIER)
                        .build()
                        .identityFingerprint());
    }

    @Test
    void identityConfigurationErrors() {
        assertThatThrownBy(() ->
                        NasRegistry.from(Config.of(Map.of("nas.any.address", "0.0.0.0/0", "nas.any.secret", "s"))))
                .hasMessageContaining("nas.any.identity");
        assertThatThrownBy(() -> NasRegistry.from(Config.of(Map.of(
                        "nas.x.address",
                        "10.0.0.0/8",
                        "nas.x.secret",
                        "s",
                        "nas.x.identity",
                        "source-ip, nas-identifier"))))
                .hasMessageContaining("cannot be combined");
        assertThatThrownBy(() -> NasRegistry.from(
                        Config.of(Map.of("nas.x.address", "10.0.0.0/8", "nas.x.secret", "s", "nas.x.identity", "mac"))))
                .hasMessageContaining("unknown value \"mac\"");
        assertThatThrownBy(() -> NasRegistry.from(Config.of(Map.of(
                        "nas.x.address",
                        "10.0.0.0/8",
                        "nas.x.secret",
                        "s",
                        "nas.x.identity",
                        "nas-identifier,nas-identifier"))))
                .hasMessageContaining("listed twice");
    }

    @Test
    void idleTimeoutPerEntry() throws Exception {
        NasRegistry registry = NasRegistry.from(Config.of(Map.of(
                "nas.wifi.address", "10.1.0.0/16",
                "nas.wifi.secret", "s",
                "nas.wifi.idle.timeout", "15m",
                "nas.bng.address", "10.2.0.1",
                "nas.bng.secret", "s")));
        assertThat(registry.lookup(InetAddress.getByName("10.1.2.3")).idleTimeoutMinutes())
                .isEqualTo(15);
        assertThat(registry.lookup(InetAddress.getByName("10.2.0.1")).idleTimeoutMinutes())
                .as("the cluster default")
                .isZero();
        for (String bad : List.of("90s", "30s", "0m", "65536m")) {
            assertThatThrownBy(() -> NasRegistry.from(Config.of(
                            Map.of("nas.x.address", "10.0.0.1", "nas.x.secret", "s", "nas.x.idle.timeout", bad))))
                    .as(bad)
                    .hasMessageContaining("nas.x.idle.timeout");
        }
    }

    @Test
    void accessRequestsRequireMessageAuthenticatorUnlessTheEntrySaysOtherwise() throws Exception {
        NasRegistry registry = NasRegistry.from(Config.of(Map.of(
                "nas.a.address", "10.0.0.1",
                "nas.a.secret", "s",
                "nas.b.address", "10.0.0.2",
                "nas.b.secret", "s",
                "nas.b.access.message-authenticator", "optional")));
        assertThat(registry.lookup(InetAddress.getByName("10.0.0.1")).accessMessageAuthenticator())
                .isEqualTo(NasClient.MessageAuthenticatorPolicy.REQUIRED);
        assertThat(registry.lookup(InetAddress.getByName("10.0.0.2")).accessMessageAuthenticator())
                .isEqualTo(NasClient.MessageAuthenticatorPolicy.OPTIONAL);
    }

    @Test
    void entriesIdentifiedByTheirRadsecCertificateHaveNoAddress() {
        NasRegistry registry = NasRegistry.from(io.radiusward.common.config.Config.of(java.util.Map.of(
                "nas.roaming.radsec", "true",
                "nas.roaming.radsec.identity", "wlc.roaming.test",
                "nas.core.address", "10.0.0.1",
                "nas.core.secret", "s")));
        org.assertj.core.api.Assertions.assertThat(registry.clients())
                .filteredOn(NasClient::certificateOnly)
                .extracting(NasClient::name)
                .containsExactly("roaming");
        org.assertj.core.api.Assertions.assertThatThrownBy(() -> NasRegistry.from(
                        io.radiusward.common.config.Config.of(java.util.Map.of("nas.x.radsec", "true"))))
                .hasMessageContaining("nas.x.address: required");
    }

    @Test
    void concurrentIpv6SendersAlwaysGetTheirOwnEntry() throws Exception {
        // agents on their own threads look up at once: the cached last sender must never pair one sender's address
        // with another sender's entry
        int senders = 4;
        Map<String, String> settings = new java.util.HashMap<>();
        InetAddress[] addresses = new InetAddress[senders];
        for (int i = 0; i < senders; i++) {
            settings.put("nas.n" + i + ".address", "2001:db8:" + i + "::/64");
            settings.put("nas.n" + i + ".secret", "s" + i);
            addresses[i] = InetAddress.getByName("2001:db8:" + i + "::1"); // one object per sender, as the JDK does
        }
        NasRegistry r = NasRegistry.from(Config.of(settings));
        NasClient[] expected = new NasClient[senders];
        for (int i = 0; i < senders; i++) {
            expected[i] = r.lookup(addresses[i]);
            assertThat(expected[i].name()).isEqualTo("n" + i);
        }
        java.util.concurrent.atomic.AtomicLong wrong = new java.util.concurrent.atomic.AtomicLong();
        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        long until = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(2);
        Thread[] threads = new Thread[senders];
        for (int i = 0; i < senders; i++) {
            int me = i;
            threads[i] = new Thread(() -> {
                try {
                    go.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
                while (System.nanoTime() - until < 0) {
                    for (int n = 0; n < 1000; n++) {
                        if (r.lookup(addresses[me]) != expected[me]) {
                            wrong.incrementAndGet();
                        }
                    }
                }
            });
            threads[i].start();
        }
        go.countDown();
        for (Thread t : threads) {
            t.join();
        }
        assertThat(wrong.get())
                .as("lookups answered with another sender's entry")
                .isZero();
    }

    @Test
    void ipv6EntriesMatchLongestPrefixFirst() throws Exception {
        NasRegistry r = NasRegistry.from(Config.of(Map.of(
                "nas.lab.address", "2001:db8:1::/48",
                "nas.lab.secret", "lab",
                "nas.ap.address", "2001:db8:1:2::/64",
                "nas.ap.secret", "ap",
                "nas.one.address", "2001:db8:1:2::7",
                "nas.one.secret", "one",
                "nas.v4.address", "10.0.0.1",
                "nas.v4.secret", "v4")));
        java.net.InetAddress seven = java.net.InetAddress.getByName("2001:db8:1:2::7");
        assertThat(r.lookup(seven).name()).as("the /128").isEqualTo("one");
        assertThat(r.lookup(seven).name()).as("the same sender again: cached").isEqualTo("one");
        assertThat(r.lookup(java.net.InetAddress.getByName("2001:db8:1:2::8")).name())
                .isEqualTo("ap");
        assertThat(r.lookup(java.net.InetAddress.getByName("2001:db8:1:9::1")).name())
                .isEqualTo("lab");
        assertThat(r.lookup(java.net.InetAddress.getByName("2001:db8:2::1"))).isNull();
        assertThat(r.lookup(java.net.InetAddress.getByName("10.0.0.1")).name()).isEqualTo("v4");
        NasClient one = r.clients().stream()
                .filter(c -> c.name().equals("one"))
                .findFirst()
                .orElseThrow();
        assertThat(one.ipv6()).isTrue();
        assertThat(one.singleAddress()).isTrue();
        assertThat(one.matches(0)).as("never an IPv4 match").isFalse();
        assertThat(one.matches6(new byte[4])).isFalse();

        for (String[] wrong : new String[][] {
            {"2001:db8::/129", "invalid prefix length"},
            {"2001:db8::zz", "expected an IPv6 address"},
        }) {
            assertThatThrownBy(
                            () -> NasRegistry.from(Config.of(Map.of("nas.x.address", wrong[0], "nas.x.secret", "s"))))
                    .hasMessageContaining(wrong[1]);
        }
        assertThatThrownBy(() -> NasRegistry.from(Config.of(Map.of(
                        "nas.a.address",
                        "2001:db8::1",
                        "nas.a.secret",
                        "s",
                        "nas.b.address",
                        "2001:db8:0::1/128",
                        "nas.b.secret",
                        "s"))))
                .hasMessageContaining("duplicate address");
    }

    @Test
    void replaceTakesTheEntriesOfAReloadedConfiguration() throws Exception {
        NasRegistry registry = NasRegistry.from(io.radiusward.common.config.Config.of(Map.of(
                "nas.a.address",
                "10.0.0.1",
                "nas.a.secret",
                "one",
                "nas.v6.address",
                "2001:db8::1",
                "nas.v6.secret",
                "x")));
        java.net.InetAddress v6 = java.net.InetAddress.getByName("2001:db8::1");
        assertThat(registry.lookup(v6).name()).isEqualTo("v6");
        registry.replace(NasRegistry.configured(
                io.radiusward.common.config.Config.of(Map.of("nas.b.address", "10.0.0.0/24", "nas.b.secret", "two"))));
        assertThat(registry.lookup(java.net.InetAddress.getByName("10.0.0.1")).name())
                .isEqualTo("b");
        assertThat(registry.lookup(v6)).as("no stale IPv6 cache").isNull();
        assertThat(registry.clients()).extracting(NasClient::name).containsExactly("b");
    }

    @Test
    void anEntryOffUdpIsFoundButMarkedAndNeedsASecretOnlyForTcp() throws Exception {
        NasRegistry registry = NasRegistry.from(Config.of(Map.of(
                "nas.sw.address", "10.0.0.1",
                "nas.sw.secret", "s",
                "nas.sw.tcp", "true",
                "nas.sw.udp", "false",
                "nas.core.address", "10.0.0.2",
                "nas.core.tacacs.key", "k",
                "nas.core.udp", "false")));
        assertThat(registry.lookup(InetAddress.getByName("10.0.0.1")).udp())
                .as("TCP only")
                .isFalse();
        assertThat(registry.lookup(InetAddress.getByName("10.0.0.2")).udp())
                .as("TACACS+ only, no secret")
                .isFalse();
        assertThatThrownBy(() -> NasRegistry.from(
                        Config.of(Map.of("nas.x.address", "10.0.0.3", "nas.x.tcp", "true", "nas.x.udp", "false"))))
                .as("plain TCP signs with the shared secret")
                .hasMessageContaining("nas.x.secret");
        assertThatThrownBy(() -> NasRegistry.from(Config.of(Map.of("nas.y.address", "10.0.0.4", "nas.y.udp", "false"))))
                .hasMessageContaining("nas.y.udp: false leaves it no transport");
        assertThat(NasRegistry.from(Config.of(Map.of("nas.z.address", "10.0.0.5", "nas.z.secret", "s")))
                        .lookup(InetAddress.getByName("10.0.0.5"))
                        .udp())
                .as("on by default")
                .isTrue();
    }
}

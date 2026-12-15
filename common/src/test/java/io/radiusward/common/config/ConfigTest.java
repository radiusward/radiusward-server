/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.common.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.common.Profile;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ConfigTest {

    @Test
    void filesLoadInOrderAndEnvironmentWins(@TempDir Path dir) throws IOException {
        Path base = Files.writeString(dir.resolve("base.properties"), "a=1\nb=base\ncluster.node-id=0\n");
        Path local = Files.writeString(dir.resolve("local.properties"), "b=local\n");
        Config config = Config.load(List.of(base, local), Map.of("RADIUSWARD_CLUSTER_NODE_ID", "2"));
        assertThat(config.integer("a")).isEqualTo(1);
        assertThat(config.string("b")).isEqualTo("local");
        assertThat(config.integer("cluster.node-id")).isEqualTo(2);
        assertThat(Config.envName("cluster.node-id")).isEqualTo("RADIUSWARD_CLUSTER_NODE_ID");
    }

    @Test
    void envReferencesForSecrets() {
        Config config = Config.of(
                Map.of("nas.core.secret", "${env:CORE_SECRET}", "x", "pre-${env:MISSING:-fallback}-post"),
                Map.of("CORE_SECRET", "s3cr$t"));
        assertThat(config.string("nas.core.secret")).isEqualTo("s3cr$t");
        assertThat(config.string("x")).isEqualTo("pre-fallback-post");
        Config broken = Config.of(Map.of("y", "${env:NOT_SET}"));
        assertThatThrownBy(() -> broken.string("y")).hasMessage("y: environment variable NOT_SET is not set");
    }

    @Test
    void typedValues() {
        Config config = Config.of(map(
                "d1", "250ms", "d2", "10s", "d3", "5m", "d4", "2h", "d5", "1d", "d6", "42", "s1", "64k", "s2", "4m",
                "s3", "1g", "s4", "512", "b", "yes", "l", "a, b,,c", "n", "1_000", "e", "large"));
        assertThat(config.duration("d1")).isEqualTo(Duration.ofMillis(250));
        assertThat(config.duration("d2")).isEqualTo(Duration.ofSeconds(10));
        assertThat(config.duration("d3")).isEqualTo(Duration.ofMinutes(5));
        assertThat(config.duration("d4")).isEqualTo(Duration.ofHours(2));
        assertThat(config.duration("d5")).isEqualTo(Duration.ofDays(1));
        assertThat(config.duration("d6")).isEqualTo(Duration.ofMillis(42));
        assertThat(config.bytes("s1")).isEqualTo(65_536);
        assertThat(config.bytes("s2")).isEqualTo(4L << 20);
        assertThat(config.bytes("s3")).isEqualTo(1L << 30);
        assertThat(config.bytes("s4")).isEqualTo(512);
        assertThat(config.bool("b", false)).isTrue();
        assertThat(config.list("l")).containsExactly("a", "b", "c");
        assertThat(config.longValue("n")).isEqualTo(1000);
        assertThat(config.enumValue("e", Profile.class, Profile.SMALL)).isEqualTo(Profile.LARGE);
    }

    private static Map<String, String> map(String... keyValues) {
        Map<String, String> map = new java.util.HashMap<>();
        for (int i = 0; i < keyValues.length; i += 2) {
            map.put(keyValues[i], keyValues[i + 1]);
        }
        return map;
    }

    @Test
    void fallbacks() {
        Config config = Config.of(Map.of());
        assertThat(config.string("x", "d")).isEqualTo("d");
        assertThat(config.integer("x", 3)).isEqualTo(3);
        assertThat(config.longValue("x", 4)).isEqualTo(4);
        assertThat(config.bool("x", true)).isTrue();
        assertThat(config.duration("x", Duration.ZERO)).isZero();
        assertThat(config.bytes("x", 7)).isEqualTo(7);
        assertThat(config.list("x", List.of("z"))).containsExactly("z");
        assertThat(config.enumValue("x", Profile.class, Profile.SMALL)).isEqualTo(Profile.SMALL);
        assertThat(config.has("x")).isFalse();
    }

    @Test
    void errorsNameKeyAndEnvironmentVariable() {
        Config config = Config.of(Map.of("port", "abc", "flag", "maybe", "d", "soon", "s", "lots", "p", "huge"));
        assertThatThrownBy(() -> config.string("missing.key"))
                .isInstanceOf(ConfigException.class)
                .hasMessage("missing.key: required (set it in the properties file or RADIUSWARD_MISSING_KEY)");
        assertThatThrownBy(() -> config.integer("port")).hasMessage("port: expected an integer, got \"abc\"");
        assertThatThrownBy(() -> config.longValue("port")).hasMessageContaining("expected an integer");
        assertThatThrownBy(() -> config.bool("flag", false)).hasMessageContaining("true or false");
        assertThatThrownBy(() -> config.duration("d")).hasMessageContaining("a duration");
        assertThatThrownBy(() -> config.bytes("s")).hasMessageContaining("a size");
        assertThatThrownBy(() -> config.enumValue("p", Profile.class, Profile.SMALL))
                .hasMessageContaining("one of [small, standard, large]");
    }

    @Test
    void namesAndOverrides(@TempDir Path dir) throws IOException {
        Path file = Files.writeString(
                dir.resolve("nas.properties"),
                "nas.core.address=10.0.0.1\nnas.core.secret=a\nnas.edge.address=10.0.0.2\nother=1\n");
        Config config = Config.load(file).with(Map.of("other", "2"));
        assertThat(config.names("nas")).containsExactly("core", "edge");
        assertThat(config.names("nas.")).containsExactly("core", "edge");
        assertThat(config.integer("other")).isEqualTo(2);
        assertThatThrownBy(() -> Config.load(dir.resolve("missing.properties")))
                .hasMessageContaining("cannot read configuration file");
    }

    @Test
    void subsetResolvesNestedKeysAndOverrides() {
        Config config = Config.of(
                java.util.Map.of("sink.pg.url", "jdbc:x", "sink.pg.batch.rows", "10", "sink.file.dir", "/d"),
                java.util.Map.of("RADIUSWARD_SINK_PG_URL", "jdbc:env"));
        assertThat(config.subset("sink.pg"))
                .containsExactly(java.util.Map.entry("batch.rows", "10"), java.util.Map.entry("url", "jdbc:env"));
        assertThat(config.subset("nothing")).isEmpty();
    }

    @Test
    void profiles() {
        assertThat(Profile.SMALL.termLengthParam()).isEqualTo("term-length=2m");
        assertThat(Profile.STANDARD.ipcTermLengthParam()).isEqualTo("term-length=8m");
        assertThat(Profile.LARGE.threadingMode()).isEqualTo("DEDICATED");
        for (Profile p : Profile.values()) {
            assertThat(Integer.bitCount(p.loggingRingSize())).isEqualTo(1);
            assertThat(p.idleStrategy()).isNotNull();
            assertThat(p.maxSessions()).isPositive();
            assertThat(p.pendingRequests()).isPositive();
            assertThat(Profile.IDLE_STRATEGIES).contains(p.idleStrategyName());
        }
        for (String name : Profile.IDLE_STRATEGIES) {
            assertThat(Profile.idleStrategy(name)).isNotNull();
        }
        assertThat(Profile.idleStrategy("backoff-100us")).isNotSameAs(Profile.idleStrategy("backoff-100us"));
        assertThatThrownBy(() -> Profile.idleStrategy("yield")).hasMessageContaining("known:");
    }

    @Test
    void commandLineArgs() {
        assertThat(ConfigArgs.files(new String[] {"--config", "a.properties", "--config", "b.properties"}, "u"))
                .containsExactly(Path.of("a.properties"), Path.of("b.properties"));
        assertThatThrownBy(() -> ConfigArgs.files(new String[0], "x --config f"))
                .hasMessage("usage: x --config f");
        assertThatThrownBy(() -> ConfigArgs.files(new String[] {"--config"}, "u"))
                .hasMessage("usage: u");
        assertThatThrownBy(() -> ConfigArgs.files(new String[] {"other"}, "u")).hasMessage("usage: u");
    }

    @Test
    void numbersInARangeAndAtLeastAMinimumNameTheKey() {
        Config config = Config.of(Map.of("retries", "11", "pending", "0", "port", "70000", "ok", "5"));
        assertThat(config.integer("ok", 1, 0, 10)).isEqualTo(5);
        assertThat(config.integer("missing", 3, 0, 10)).isEqualTo(3);
        assertThatThrownBy(() -> config.integer("retries", 2, 0, 10))
                .hasMessage("retries: expected 0 to 10, got \"11\"");
        assertThat(config.atLeast("ok", 1, 1)).isEqualTo(5);
        assertThatThrownBy(() -> config.atLeast("pending", 1024, 1))
                .hasMessage("pending: expected at least 1, got \"0\"");
        assertThat(config.port("missing", 1813)).isEqualTo(1813);
        assertThatThrownBy(() -> config.port("port", 1813)).hasMessage("port: expected 0 to 65535, got \"70000\"");
    }

    @Test
    void aDurationOfMoreThanZero() {
        Config config = Config.of(Map.of("zero", "0s", "ok", "250ms"));
        assertThat(config.positive("ok", Duration.ofSeconds(1))).isEqualTo(Duration.ofMillis(250));
        assertThat(config.positive("missing", Duration.ofSeconds(1))).isEqualTo(Duration.ofSeconds(1));
        assertThatThrownBy(() -> config.positive("zero", Duration.ofSeconds(1)))
                .hasMessage("zero: expected more than zero, got \"0s\"");
    }

    @Test
    void aChoiceInAnyCaseComesBackAsAllowedSpellsIt() {
        Config config =
                Config.of(Map.of("transport", " TLS ", "versions", "tlsv1.3", "bad", "sctp", "list", "TLSv1.2, SSLv3"));
        assertThat(config.choice("transport", "udp", "udp", "tls", "tcp", "dtls"))
                .isEqualTo("tls");
        assertThat(config.choice("missing", "udp", "udp", "tls")).isEqualTo("udp");
        assertThatThrownBy(() -> config.choice("bad", "udp", "udp", "tls", "tcp", "dtls"))
                .hasMessage("bad: expected udp, tls, tcp or dtls, got \"sctp\"");
        assertThatThrownBy(() -> config.choice("bad", "a", "keep")).hasMessage("bad: expected keep, got \"sctp\"");
        assertThat(config.choices("versions", List.of("TLSv1.2"), "TLSv1.2", "TLSv1.3"))
                .containsExactly("TLSv1.3");
        assertThat(config.choices("missing", List.of("TLSv1.2", "TLSv1.3"), "TLSv1.2", "TLSv1.3"))
                .containsExactly("TLSv1.2", "TLSv1.3");
        assertThatThrownBy(() -> config.choices("list", List.of(), "TLSv1.2", "TLSv1.3"))
                .hasMessage("list: expected TLSv1.2 or TLSv1.3, got \"SSLv3\"");
    }

    @Test
    void theNamesWithAFlagSet() {
        Config config = Config.of(Map.of(
                "nas.core.tcp", "yes",
                "nas.core.address", "10.0.0.1",
                "nas.edge.tcp", "false",
                "nas.ap.address", "10.0.0.2",
                "nas.branch.tcp", "on"));
        assertThat(config.namesWhere("nas", "tcp")).containsExactly("branch", "core");
        assertThat(config.namesWhere("nas.", "dtls")).isEmpty();
    }

    @Test
    void anOptionalPathIsNullWhenUnsetOrBlank() {
        Config config = Config.of(Map.of("ca", " /etc/radiusward/ca.pem ", "blank", " "));
        assertThat(config.optionalPath("ca")).isEqualTo(Path.of("/etc/radiusward/ca.pem"));
        assertThat(config.optionalPath("blank")).isNull();
        assertThat(config.optionalPath("missing")).isNull();
    }

    @Test
    void aScopedViewTakesASectionFromUnderAPrefixAndNeverMixesItWithTheOuterOne() {
        Config c = Config.of(
                java.util.Map.of(
                        "auth.stores", "staff",
                        "auth.store.staff.type", "file",
                        "auth.log.dir", "/var/log/radiusward",
                        "server.id", "3",
                        "virtual-server.h.auth.stores", "guests",
                        "virtual-server.h.auth.store.guests.secret", "${env:GUEST_SECRET}"),
                java.util.Map.of(
                        "GUEST_SECRET", "s3cret",
                        "RADIUSWARD_AUTH_STORES", "from-env",
                        "RADIUSWARD_VIRTUAL_SERVER_H_AUTH_STORE_GUESTS_TYPE", "http"));
        Config h = c.scoped("virtual-server.h.", "auth.", java.util.Set.of("auth.log."));
        assertThat(h.string("auth.stores")).isEqualTo("guests");
        assertThat(h.string("auth.store.guests.secret"))
                .as("${env:} still resolves")
                .isEqualTo("s3cret");
        assertThat(h.has("auth.store.staff.type"))
                .as("nothing of the outer section")
                .isFalse();
        assertThat(h.string("auth.log.dir")).as("kept: process-wide").isEqualTo("/var/log/radiusward");
        assertThat(h.string("server.id")).isEqualTo("3");
        assertThat(c.string("auth.stores"))
                .as("the outer one keeps its environment override")
                .isEqualTo("from-env");
        assertThat(h.has("auth.store.guests.type"))
                .as("an override of a key only the environment sets is not seen, as for every key")
                .isFalse();
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.radiusward.common.config.Config;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * NAS entries in the configuration database (ADR 0075): written through {@link ConfigWrites}, checked as a start
 * would check them, applied with the file's settings, their secrets sealed and opened only to their own entry and key.
 */
class NasRowsTest {

    private static final Config FILE = Config.of(Map.of(
            "virtual-server.marina.accounting.port", "21823",
            "nas.local.address", "127.0.0.1",
            "nas.local.secret", "s"));

    private final ConfigDatabaseWritesTest.Memory memory = new ConfigDatabaseWritesTest.Memory();
    private final List<Config> reloads = new ArrayList<>();
    private final SecretSeal seal = new SecretSeal(new byte[32]);

    private ConfigDatabase started(SecretSeal seal) {
        ConfigDatabase db = new ConfigDatabase(memory, Duration.ofSeconds(5), seal);
        db.atStart(FILE, Duration.ofSeconds(1), ServerMain::check);
        db.start(c -> {
            ServerMain.check(c);
            reloads.add(c);
            return "ok";
        });
        return db;
    }

    private static ConfigWrites.Refused refused(ThrowingWrite write) {
        return catchThrowableOfType(ConfigWrites.Refused.class, write::run);
    }

    private interface ThrowingWrite {
        void run() throws Exception;
    }

    private static Map<String, String> settings(String... kv) {
        Map<String, String> out = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            out.put(kv[i], kv[i + 1]);
        }
        return out;
    }

    @Test
    void anEntryIsCheckedSealedAndAppliedAtOnce() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            ConfigWrites.NasWritten w = db.writes()
                    .createNas(
                            "switch-1",
                            settings("address", "10.1.0.5", "virtual-server", "marina", "vendor", "cisco"),
                            Map.of("secret", "switch-secret"),
                            Set.of(),
                            "config.api.token");
            assertThat(w.generated())
                    .as("given, not generated: nothing to answer")
                    .isEmpty();
            assertThat(w.refusal()).isNull();
            Config applied = reloads.getLast();
            assertThat(applied.string("nas.switch-1.address")).isEqualTo("10.1.0.5");
            assertThat(applied.string("nas.switch-1.secret")).isEqualTo("switch-secret");
            assertThat(applied.string("nas.switch-1.virtual-server")).isEqualTo("marina");
            assertThat(db.nasNames()).containsExactly("switch-1");
            assertThat(db.names()).as("no virtual server row").isEmpty();
            String sealed = memory.nas.get("switch-1").secrets().get("secret");
            assertThat(new String(Base64.getDecoder().decode(sealed), java.nio.charset.StandardCharsets.UTF_8))
                    .as("sealed at rest")
                    .doesNotContain("switch-secret");
            assertThat(memory.nas.get("switch-1").toString()).doesNotContain(sealed);
        }
    }

    @Test
    void generatedSecretsAreAnsweredOnceAndUsed() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            ConfigWrites.NasWritten w = db.writes()
                    .createNas(
                            "wlc",
                            settings("address", "10.2.0.0/24", "tacacs", "true"),
                            Map.of(),
                            Set.of("secret", "tacacs.key"),
                            "t");
            assertThat(w.generated()).containsOnlyKeys("secret", "tacacs.key");
            assertThat(w.generated().get("secret"))
                    .hasSize(32)
                    .isNotEqualTo(w.generated().get("tacacs.key"));
            assertThat(reloads.getLast().string("nas.wlc.secret"))
                    .isEqualTo(w.generated().get("secret"));
            assertThat(reloads.getLast().string("nas.wlc.tacacs.key"))
                    .isEqualTo(w.generated().get("tacacs.key"));
            assertThat(w.toString()).doesNotContain(w.generated().get("secret"));
        }
    }

    @Test
    void whatAStartWouldRefuseIsRefusedBeforeItIsStored() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            assertThat(refused(() -> db.writes()
                                    .createNas(
                                            "local",
                                            settings("address", "10.0.0.1"),
                                            Map.of("secret", "x"),
                                            Set.of(),
                                            "t"))
                            .status)
                    .as("the file's")
                    .isEqualTo(409);
            ConfigWrites.Refused name = refused(
                    () -> db.writes().createNas("bad.name", settings("address", "10.0.0.1"), Map.of(), Set.of(), "t"));
            assertThat(name.problems.getFirst().field()).isEqualTo("name");
            ConfigWrites.Refused inSettings = refused(() -> db.writes()
                    .createNas("sw", settings("address", "10.0.0.1", "secret", "plain"), Map.of(), Set.of(), "t"));
            assertThat(inSettings.status).isEqualTo(422);
            assertThat(inSettings.problems.getFirst().message()).contains("set it through the API's secrets");
            assertThat(refused(() -> db.writes()
                                    .createNas(
                                            "sw",
                                            settings("address", "10.0.0.1"),
                                            Map.of("password", "x"),
                                            Set.of(),
                                            "t"))
                            .problems
                            .getFirst()
                            .field())
                    .isEqualTo("secrets.password");
            assertThat(refused(() -> db.writes()
                                    .createNas(
                                            "sw",
                                            settings("address", "10.0.0.1"),
                                            Map.of("secret", "x"),
                                            Set.of("secret"),
                                            "t"))
                            .problems
                            .getFirst()
                            .message())
                    .contains("given and to be generated");
            ConfigWrites.Refused address = refused(() -> db.writes()
                    .createNas("sw", settings("address", "not-an-address"), Map.of("secret", "x"), Set.of(), "t"));
            assertThat(address.status).isEqualTo(422);
            assertThat(address.problems.getFirst().field()).isEqualTo("address");
            ConfigWrites.Refused vs = refused(() -> db.writes()
                    .createNas(
                            "sw",
                            settings("address", "10.0.0.9", "virtual-server", "nowhere"),
                            Map.of("secret", "x"),
                            Set.of(),
                            "t"));
            assertThat(vs.status).isEqualTo(422);
            assertThat(vs.problems.getFirst().field()).isEqualTo("virtual-server");
            assertThat(memory.nas).as("nothing stored").isEmpty();
        }
        try (ConfigDatabase db = started(null)) {
            ConfigWrites.Refused noKey = refused(() ->
                    db.writes().createNas("sw", settings("address", "10.0.0.1"), Map.of("secret", "x"), Set.of(), "t"));
            assertThat(noKey.problems.getFirst().field()).isEqualTo("secrets.secret");
            assertThat(noKey.problems.getFirst().message()).contains("config.secrets.key-file");
            db.writes()
                    .createNas(
                            "ap-by-cert",
                            settings("radsec", "true", "radsec.identity", "ap.example"),
                            Map.of(),
                            Set.of(),
                            "t");
            assertThat(db.nasNames()).as("no secret, no key file needed").containsExactly("ap-by-cert");
        }
    }

    @Test
    void aCatchAllsNameIsTaken() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            db.writes()
                    .create(
                            "harbour",
                            settings("accounting.port", "21813", "catch-all.address", "198.51.100.0/28"),
                            "t");
            assertThat(refused(() -> db.writes()
                                    .createNas(
                                            "harbour-catch-all",
                                            settings("address", "10.0.0.1"),
                                            Map.of("secret", "x"),
                                            Set.of(),
                                            "t"))
                            .status)
                    .isEqualTo(409);
        }
    }

    @Test
    void aReplaceKeepsTheSecretsItDoesNotNameAndNeedsItsVersion() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            long v1 = db.writes()
                    .createNas(
                            "sw",
                            settings("address", "10.0.0.1", "tacacs", "true"),
                            Map.of("secret", "one", "tacacs.key", "key"),
                            Set.of(),
                            "t")
                    .version();
            Map<String, String> secrets = new HashMap<>();
            secrets.put("tacacs.key", null); // removed
            long v2 = db.writes()
                    .replaceNas("sw", settings("address", "10.0.0.2"), secrets, Set.of(), v1, "t")
                    .version();
            Config applied = reloads.getLast();
            assertThat(applied.string("nas.sw.address")).isEqualTo("10.0.0.2");
            assertThat(applied.string("nas.sw.secret")).as("kept").isEqualTo("one");
            assertThat(applied.has("nas.sw.tacacs.key")).isFalse();
            assertThat(memory.nas.get("sw").secrets()).containsOnlyKeys("secret");
            assertThat(refused(() -> db.writes()
                                    .replaceNas("sw", settings("address", "10.0.0.3"), Map.of(), Set.of(), v1, "t"))
                            .status)
                    .isEqualTo(412);
            assertThat(refused(() -> db.writes().replaceNas("none", settings(), Map.of(), Set.of(), 1, "t")).status)
                    .isEqualTo(404);
            assertThat(refused(() -> db.writes().replaceNas("local", settings(), Map.of(), Set.of(), 1, "t")).status)
                    .isEqualTo(409);
            ConfigWrites.NasWritten w =
                    db.writes().replaceNas("sw", settings("address", "10.0.0.2"), Map.of(), Set.of("secret"), v2, "t");
            assertThat(reloads.getLast().string("nas.sw.secret"))
                    .isEqualTo(w.generated().get("secret"));
        }
    }

    @Test
    void aDeletedEntryGoesAndItsVirtualServerCanGoAfterIt() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            long vs = db.writes()
                    .create("pier", settings("accounting.port", "21833"), "t")
                    .version();
            long nas = db.writes()
                    .createNas(
                            "pier-ap",
                            settings("address", "10.3.0.0/24", "virtual-server", "pier"),
                            Map.of("secret", "x"),
                            Set.of(),
                            "t")
                    .version();
            ConfigWrites.Refused inUse = refused(() -> db.writes().delete("pier", vs, "t"));
            assertThat(inUse.status).as("a NAS row still names it").isEqualTo(409);
            assertThat(inUse.getMessage()).contains("pier");
            assertThat(refused(() -> db.writes().deleteNas("pier-ap", nas + 1, "t")).status)
                    .isEqualTo(412);
            db.writes().deleteNas("pier-ap", nas, "t");
            assertThat(reloads.getLast().has("nas.pier-ap.address")).isFalse();
            assertThat(memory.nas).isEmpty();
            assertThat(refused(() -> db.writes().deleteNas("pier-ap", nas, "t")).status)
                    .isEqualTo(404);
            db.writes().delete("pier", vs, "t");
            assertThat(db.names()).isEmpty();
        }
    }

    @Test
    void aBadRowStoredByHandIsRefusedAloneAndASecretOpensOnlyForItsEntry() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            db.writes()
                    .createNas("good", settings("address", "10.4.0.1"), Map.of("secret", "good-secret"), Set.of(), "t");
            String sealed = memory.nas.get("good").secrets().get("secret");
            memory.nas.put(
                    "copy", ConfigRow.nas("copy", settings("address", "10.4.0.2"), 99, null, Map.of("secret", sealed)));
            memory.nas.put("broken", ConfigRow.nas("broken", settings("address", "nope"), 98, null, Map.of()));
            db.check(c -> {
                ServerMain.check(c);
                reloads.add(c);
                return "ok";
            });
            assertThat(db.nasNames()).containsExactly("good");
            assertThat(db.nasRefusal("copy")).as("sealed to good's entry").contains("does not open");
            assertThat(db.nasRefusal("broken")).contains("nas.broken.address");
            assertThat(reloads.getLast().string("nas.good.secret")).isEqualTo("good-secret");
            io.radiusward.common.management.JsonWriter state = new io.radiusward.common.management.JsonWriter();
            db.writeState(state);
            assertThat(state.finish()).contains("\"nas:broken\"").doesNotContain("good-secret");
        }
    }
}

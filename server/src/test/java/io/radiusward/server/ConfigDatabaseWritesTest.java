/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowableOfType;

import io.radiusward.common.config.Config;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;

/** ADR 0074, V6b and V6c: writes checked as a start would, versions, the sealed catch-all secret and its rotation. */
class ConfigDatabaseWritesTest {

    private static final Config FILE = Config.of(Map.of(
            "virtual-server.marina.accounting.port", "21823",
            "nas.local.address", "127.0.0.1",
            "nas.local.secret", "s"));

    /** The tables in memory. */
    static final class Memory implements ConfigStore {

        private static Map<String, String> secretsAfter(
                ConfigRow r, Map<String, byte[]> put, java.util.Set<String> drop) {
            Map<String, String> out = new TreeMap<>(r.secrets());
            put.forEach((k, v) -> out.put(k, b64(v)));
            out.keySet().removeAll(drop);
            return out;
        }

        final Map<String, ConfigRow> rows = new TreeMap<>();
        /** NAS entries' rows (ADR 0075), by name. */
        final Map<String, ConfigRow> nas = new TreeMap<>();

        final List<PortStateRow> ports = new ArrayList<>();
        long sequence = 10;

        @Override
        public List<ConfigRow> read() throws java.sql.SQLException {
            down();
            List<ConfigRow> all = new ArrayList<>(rows.values());
            all.addAll(nas.values());
            return List.copyOf(all);
        }

        @Override
        public long createNas(String name, Map<String, String> settings, String by, Map<String, byte[]> sealed)
                throws java.sql.SQLException {
            down();
            if (nas.containsKey(name)) {
                return -1;
            }
            Map<String, String> secrets = new TreeMap<>();
            sealed.forEach((k, v) -> secrets.put(k, b64(v)));
            nas.put(name, ConfigRow.nas(name, settings, ++sequence, null, secrets));
            return sequence;
        }

        @Override
        public long replaceNas(
                String name,
                Map<String, String> settings,
                long expected,
                String by,
                Map<String, byte[]> put,
                java.util.Set<String> drop)
                throws java.sql.SQLException {
            down();
            ConfigRow r = nas.get(name);
            if (r == null) {
                return -2;
            }
            if (r.version() != expected) {
                return -1;
            }
            Map<String, String> secrets = new TreeMap<>(r.secrets());
            put.forEach((k, v) -> secrets.put(k, b64(v)));
            secrets.keySet().removeAll(drop);
            nas.put(name, ConfigRow.nas(name, settings, ++sequence, null, secrets));
            return sequence;
        }

        @Override
        public long deleteNas(String name, long expected) throws java.sql.SQLException {
            down();
            ConfigRow r = nas.get(name);
            if (r == null) {
                return -2;
            }
            if (r.version() != expected) {
                return -1;
            }
            nas.remove(name);
            return 0;
        }

        @Override
        public long create(
                String name, Map<String, String> settings, String by, byte[] sealed, Map<String, byte[]> secrets)
                throws java.sql.SQLException {
            down();
            if (rows.containsKey(name)) {
                return -1;
            }
            Map<String, String> kept = new TreeMap<>();
            secrets.forEach((k, v) -> kept.put(k, b64(v)));
            rows.put(name, new ConfigRow(name, settings, ++sequence, null, b64(sealed), null, null).withSecrets(kept));
            return sequence;
        }

        @Override
        public long replace(
                String name,
                Map<String, String> settings,
                long expected,
                String by,
                byte[] sealed,
                boolean drop,
                Map<String, byte[]> put,
                java.util.Set<String> dropSecrets)
                throws java.sql.SQLException {
            down();
            Runnable first = beforeReplace;
            beforeReplace = null;
            if (first != null) {
                first.run(); // another server's write, between this one's read and its change
            }
            ConfigRow r = rows.get(name);
            if (r == null) {
                return -2;
            }
            if (r.version() != expected) {
                return -1;
            }
            String secret = sealed != null ? b64(sealed) : drop ? null : r.secret();
            rows.put(
                    name,
                    new ConfigRow(
                                    name,
                                    settings,
                                    ++sequence,
                                    null,
                                    secret,
                                    sealed != null || drop ? null : r.previous(),
                                    sealed != null || drop ? null : r.previousUntil())
                            .withSecrets(secretsAfter(r, put, dropSecrets)));
            return sequence;
        }

        @Override
        public long delete(String name, long expected) throws java.sql.SQLException {
            down();
            ConfigRow r = rows.get(name);
            if (r == null) {
                return -2;
            }
            if (r.version() != expected) {
                return -1;
            }
            rows.remove(name);
            return 0;
        }

        @Override
        public Rotation rotate(String name, byte[] sealed, Instant until, Instant now) throws java.sql.SQLException {
            down();
            Runnable first = beforeRotate;
            beforeRotate = null;
            if (first != null) {
                first.run(); // another server's write, between this one's check and its change
            }
            ConfigRow r = rows.get(name);
            if (r == null || r.secret() == null) {
                return Rotation.NO_SECRET;
            }
            if (r.previousUntil() != null && r.previousUntil().isAfter(now)) {
                return Rotation.OVERLAP;
            }
            rows.put(name, new ConfigRow(name, r.settings(), r.version(), null, b64(sealed), r.secret(), until));
            return Rotation.ROTATED;
        }

        /** Runs once inside the next {@link #rotate}, before it looks at the row. */
        Runnable beforeRotate;

        /** Runs once inside the next {@link #replace}, before it looks at the row. */
        Runnable beforeReplace;

        /** While set, every read and write fails with it: the database is unreachable. */
        volatile java.sql.SQLException unreachable;

        private void down() throws java.sql.SQLException {
            java.sql.SQLException e = unreachable;
            if (e != null) {
                throw e;
            }
        }

        @Override
        public boolean endOverlap(String name) throws java.sql.SQLException {
            down();
            ConfigRow r = rows.get(name);
            if (r == null || r.secret() == null) {
                return false;
            }
            rows.put(name, new ConfigRow(name, r.settings(), r.version(), null, r.secret(), null, null));
            return true;
        }

        @Override
        public void ports(int serverId, List<PortStateRow> rows) {
            ports.removeIf(p -> p.serverId() == serverId);
            ports.addAll(rows);
        }

        @Override
        public List<PortStateRow> ports(String virtualServer, Duration stale) throws SQLException {
            return ports.stream()
                    .filter(p -> p.virtualServer().equals(virtualServer))
                    .toList();
        }

        private static String b64(byte[] b) {
            return b == null ? null : Base64.getEncoder().encodeToString(b);
        }
    }

    private final Memory memory = new Memory();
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

    @Test
    void aStoredCertificateIsEqualByItsContentAndNeverPrintsItsKey() {
        Instant at = Instant.parse("2026-12-20T10:00:00Z");
        var a = new ConfigStore.StoredCertificate("pier", "server", "PEM", new byte[] {1, 2, 3}, 7, at, "test");
        var b = new ConfigStore.StoredCertificate("pier", "server", "PEM", new byte[] {1, 2, 3}, 7, at, "test");
        var c = new ConfigStore.StoredCertificate("pier", "server", "PEM", new byte[] {1, 2, 4}, 7, at, "test");
        assertThat(a).isEqualTo(b).hasSameHashCodeAs(b).isNotEqualTo(c);
        assertThat(a.toString()).isEqualTo("StoredCertificate[pier, server, version 7, key sealed]");
    }

    @Test
    void aServerCertificateNeedsTheKeyFileItsKeyIsSealedWith(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        io.radiusward.testing.TestPki pki = new io.radiusward.testing.TestPki(dir, "pier");
        String pem = java.nio.file.Files.readString(pki.serverPem);
        String key = java.nio.file.Files.readString(pki.serverKey);
        try (ConfigDatabase db = started(null)) {
            ConfigWrites.Refused r = refused(() -> db.writes().createCertificate("pier", "server", pem, key, "test"));
            assertThat(r.status).isEqualTo(409);
            assertThat(r.getMessage()).contains("needs config.secrets.key-file");
            assertThat(refused(() -> db.writes().createCertificate("pier/x", "server", pem, key, "test")).status)
                    .as("a name that is no file name")
                    .isEqualTo(422);
        }
    }

    @Test
    void aCreatedVirtualServerIsCheckedWrittenAndAppliedAtOnce() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            ConfigWrites.Written w =
                    db.writes().create("harbour", Map.of("accounting.port", "21813"), "config.api.token");
            assertThat(w.secret()).as("no catch-all, no secret").isNull();
            assertThat(db.names()).containsExactly("harbour");
            assertThat(reloads.getLast().string("virtual-server.harbour.accounting.port"))
                    .isEqualTo("21813");

            assertThat(refused(() -> db.writes().create("harbour", Map.of("accounting.port", "21814"), "t")).status)
                    .isEqualTo(409);
            assertThat(refused(() -> db.writes().create("marina", Map.of("accounting.port", "21899"), "t")).status)
                    .as("the file's")
                    .isEqualTo(409);
            ConfigWrites.Refused bad = refused(() -> db.writes().create("pier", Map.of("accounting.port", "x"), "t"));
            assertThat(bad.status).isEqualTo(422);
            assertThat(bad.problems)
                    .containsExactly(new ConfigWrites.Problem("accounting.port", "expected an integer, got \"x\""));
            ConfigWrites.Refused taken =
                    refused(() -> db.writes().create("pier", Map.of("accounting.port", "21813"), "t"));
            assertThat(taken.problems.getFirst().field()).isEqualTo("accounting.port");
            assertThat(taken.problems.getFirst().message()).contains("already taken by virtual-server.harbour");
            // alpha sorts before harbour: the conflict is found from harbour's side, and told from alpha's
            ConfigWrites.Refused before =
                    refused(() -> db.writes().create("alpha", Map.of("accounting.port", "21813"), "t"));
            assertThat(before.status).isEqualTo(422);
            assertThat(before.problems)
                    .containsExactly(new ConfigWrites.Problem(
                            "accounting.port",
                            "UDP port 21813 is already taken by virtual-server.harbour.accounting.port"));
            assertThat(refused(() -> db.writes().create("Default", Map.of(), "t"))
                            .problems
                            .getFirst()
                            .field())
                    .isEqualTo("name");
            assertThat(memory.rows).containsOnlyKeys("harbour");
        }
    }

    @Test
    void replacingNeedsTheVersionItWasReadAt() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            long v1 = db.writes()
                    .create("harbour", Map.of("accounting.port", "21813"), "t")
                    .version();
            long v2 = db.writes()
                    .replace("harbour", Map.of("accounting.port", "21814"), v1, "t")
                    .version();
            assertThat(v2).isGreaterThan(v1);
            assertThat(reloads.getLast().string("virtual-server.harbour.accounting.port"))
                    .isEqualTo("21814");
            assertThat(refused(() -> db.writes().replace("harbour", Map.of("accounting.port", "21815"), v1, "t"))
                            .status)
                    .as("changed since")
                    .isEqualTo(412);
            assertThat(refused(() -> db.writes().replace("pier", Map.of(), 1, "t")).status)
                    .isEqualTo(404);
            assertThat(refused(() -> db.writes().replace("marina", Map.of(), 1, "t")).status)
                    .isEqualTo(409);
            assertThat(refused(() -> db.writes().replace("harbour", Map.of("accounting.port", "x"), v2, "t")).status)
                    .isEqualTo(422);
            assertThat(memory.rows.get("harbour").version())
                    .as("unchanged by a refused write")
                    .isEqualTo(v2);

            assertThat(refused(() -> db.writes().delete("harbour", v1, "t")).status)
                    .as("a delete of a version changed since: lost updates are not")
                    .isEqualTo(412);
            assertThat(memory.rows).containsKey("harbour");
            db.writes().delete("harbour", v2, "t");
            assertThat(db.names()).isEmpty();
            assertThat(refused(() -> db.writes().delete("harbour", v2, "t")).status)
                    .isEqualTo(404);
            assertThat(refused(() -> db.writes().delete("marina", 1, "t")).status)
                    .isEqualTo(409);
        }
    }

    @Test
    void aCatchAllGetsASealedSecretItsEntryAndARotationWithAnOverlap() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            Map<String, String> settings = Map.of(
                    "accounting.port",
                    "21813",
                    "catch-all.address",
                    "81.2.69.160/29",
                    "catch-all.identity",
                    "called-station-id");
            ConfigWrites.Written w = db.writes().create("harbour", settings, "t");
            assertThat(w.secret()).hasSize(32);
            assertThat(w.toString()).doesNotContain(w.secret());
            assertThat(memory.rows.get("harbour").secret())
                    .as("sealed in the table")
                    .isNotNull()
                    .doesNotContain(w.secret());
            Config applied = reloads.getLast();
            assertThat(applied.string("nas.harbour-catch-all.secret")).isEqualTo(w.secret());
            assertThat(applied.string("nas.harbour-catch-all.address")).isEqualTo("81.2.69.160/29");
            assertThat(applied.string("nas.harbour-catch-all.virtual-server")).isEqualTo("harbour");
            assertThat(applied.string("nas.harbour-catch-all.message-authenticator"))
                    .isEqualTo("required");
            assertThat(applied.string("nas.harbour-catch-all.identity")).isEqualTo("called-station-id");
            assertThat(applied.has("virtual-server.harbour.catch-all.address")).isFalse();
            assertThat(memory.rows.get("harbour").toString())
                    .doesNotContain(memory.rows.get("harbour").secret());

            ConfigWrites.Written rotated = db.writes().rotate("harbour", Duration.ofHours(24), "t");
            assertThat(rotated.secret()).isNotEqualTo(w.secret());
            assertThat(rotated.previousUntil()).isAfter(Instant.now().plus(Duration.ofHours(23)));
            Config after = reloads.getLast();
            assertThat(after.string("nas.harbour-catch-all.secret")).isEqualTo(rotated.secret());
            assertThat(after.string("nas.harbour-catch-all.secret.previous")).isEqualTo(w.secret());
            assertThat(after.string("nas.harbour-catch-all.secret.previous.until"))
                    .isEqualTo(rotated.previousUntil().toString());

            db.writes().endOverlap("harbour", "t");
            assertThat(reloads.getLast().has("nas.harbour-catch-all.secret.previous"))
                    .isFalse();
            assertThat(refused(() -> db.writes().rotate("harbour", Duration.ofDays(31), "t")).status)
                    .isEqualTo(422);

            // the catch-all taken away: its secret goes
            long version = memory.rows.get("harbour").version();
            assertThat(db.writes()
                            .replace("harbour", Map.of("accounting.port", "21813"), version, "t")
                            .secret())
                    .isNull();
            assertThat(memory.rows.get("harbour").secret()).isNull();
            assertThat(reloads.getLast().has("nas.harbour-catch-all.secret")).isFalse();
            assertThat(refused(() -> db.writes().rotate("harbour", Duration.ofHours(1), "t")).status)
                    .isEqualTo(409);
        }
    }

    @Test
    void aCatchAllNeedsTheKeyNamedNetworksAndItsOwnEntryName() throws Exception {
        try (ConfigDatabase none = started(null)) {
            ConfigWrites.Refused noKey = refused(() -> none.writes()
                    .create("harbour", Map.of("accounting.port", "1", "catch-all.address", "10.0.0.0/8"), "t"));
            assertThat(noKey.problems.getFirst().field()).isEqualTo("catch-all.address");
            assertThat(noKey.problems.getFirst().message()).contains("config.secrets.key-file");
        }
        memory.rows.clear();
        try (ConfigDatabase db = started(seal)) {
            assertThat(refused(() -> db.writes()
                                    .create(
                                            "harbour",
                                            Map.of("accounting.port", "21813", "catch-all.address", "0.0.0.0/0"),
                                            "t"))
                            .problems
                            .getFirst())
                    .isEqualTo(new ConfigWrites.Problem(
                            "catch-all.address",
                            "0.0.0.0/0 is every address; a catch-all over UDP names the networks its devices send"
                                    + " from"));
            assertThat(refused(() -> db.writes()
                                    .create(
                                            "harbour",
                                            Map.of("accounting.port", "21813", "catch-all.secret", "mine"),
                                            "t"))
                            .problems
                            .getFirst()
                            .field())
                    .isEqualTo("catch-all.secret");
            assertThat(refused(() -> db.writes()
                                    .create(
                                            "harbour",
                                            Map.of(
                                                    "accounting.port",
                                                    "21813",
                                                    "catch-all.address",
                                                    "10.0.0.1",
                                                    "catch-all.identity",
                                                    "nonsense"),
                                            "t"))
                            .problems
                            .getFirst()
                            .field())
                    .as("a NAS entry's own refusal named by the catch-all key")
                    .isEqualTo("catch-all.identity");
        }
    }

    @Test
    void aWriteTheReloadRefusesIsStoredAndSaysItWasNotApplied() throws Exception {
        try (ConfigDatabase db = new ConfigDatabase(memory, Duration.ofSeconds(5), seal)) {
            db.atStart(FILE, Duration.ofSeconds(1), ServerMain::check);
            db.reloadCheck(c -> {
                if (c.has("virtual-server.harbour.auth.reject.delay")) {
                    throw new io.radiusward.common.config.ConfigException(
                            "virtual-server.harbour.auth: with a restart only");
                }
            });
            db.start(c -> {
                if (c.has("virtual-server.harbour.listen.host")) { // as a store that does not open
                    throw new io.radiusward.common.config.ConfigException(
                            "virtual-server.harbour.listen.host: cannot bind");
                }
                return "ok";
            });
            ConfigWrites.Refused early = refused(() ->
                    db.writes().create("harbour", Map.of("accounting.port", "21813", "auth.reject.delay", "0s"), "t"));
            assertThat(early.problems).containsExactly(new ConfigWrites.Problem("auth", "with a restart only"));
            assertThat(memory.rows).as("refused before it was stored").isEmpty();

            ConfigWrites.Written late =
                    db.writes().create("harbour", Map.of("accounting.port", "21813", "listen.host", "10.9.9.9"), "t");
            assertThat(late.refusal()).isEqualTo("virtual-server.harbour.listen.host: cannot bind");
            assertThat(memory.rows).as("stored all the same").containsKey("harbour");
            assertThat(db.names()).isEmpty();
        }
    }

    @Test
    void aDeleteThatTheFileStillNeedsIsRefusedNotStored() throws Exception {
        Config file = FILE.with(Map.of(
                "nas.hotel.address", "10.0.0.9",
                "nas.hotel.secret", "s",
                "nas.hotel.virtual-server", "harbour"));
        memory.rows.put("harbour", new ConfigRow("harbour", Map.of("accounting.port", "21813"), 1));
        try (ConfigDatabase db = new ConfigDatabase(memory, Duration.ofSeconds(5), seal)) {
            db.atStart(file, Duration.ofSeconds(1), ServerMain::check);
            ConfigWrites.Refused inUse = refused(() -> db.writes().delete("harbour", 1, "t"));
            assertThat(inUse.status).isEqualTo(409);
            assertThat(inUse.getMessage()).contains("still in use").contains("nas.hotel.virtual-server");
            assertThat(memory.rows)
                    .as("never stored: every server's next start would fail")
                    .containsKey("harbour");
        }
    }

    /**
     * Two servers rotate at once: both saw no overlap. The second must not replace the first's: the row would then
     * hold the two new secrets, and the one devices still use would be gone in the middle of its overlap.
     */
    @Test
    void aRotationThatAnotherServerGotInBeforeIsRefusedAndTheOriginalSecretStays() throws Exception {
        Memory store = memory;
        try (ConfigDatabase db = started(seal)) {
            db.writes().create("harbour", Map.of("accounting.port", "21813", "catch-all.address", "10.0.0.0/24"), "t");
            String original = store.rows.get("harbour").secret();
            store.beforeRotate = () -> { // the other server's rotation, committed first
                ConfigRow r = store.rows.get("harbour");
                store.rows.put(
                        "harbour",
                        new ConfigRow(
                                "harbour",
                                r.settings(),
                                r.version(),
                                null,
                                java.util.Base64.getEncoder()
                                        .encodeToString(seal.seal("harbour", "the-other-servers-new-secret")),
                                r.secret(),
                                Instant.now().plus(Duration.ofHours(1))));
            };
            ConfigWrites.Refused refused = refused(() -> db.writes().rotate("harbour", Duration.ofHours(1), "t"));
            assertThat(refused.status).isEqualTo(409);
            assertThat(refused.getMessage()).contains("rotated just now").contains("end-overlap");
            assertThat(store.rows.get("harbour").previous())
                    .as("the secret devices still use is kept for its overlap")
                    .isEqualTo(original);
        }
    }

    /**
     * Each write while the database cannot be reached is a 503 that names no host or user, changes nothing here, and
     * works again once it is back.
     */
    @Test
    void everyWriteIsA503WhileTheDatabaseIsUnreachableAndNothingChanges() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            long version = db.writes()
                    .create("harbour", Map.of("accounting.port", "21813", "catch-all.address", "10.0.0.0/24"), "t")
                    .version();
            int reloaded = reloads.size();
            memory.unreachable = new java.sql.SQLException("connection to db-7.internal:5432 refused for user radius");

            List<ConfigWrites.Refused> refusals = List.of(
                    refused(() -> db.writes().create("quay", Map.of("accounting.port", "21863"), "t")),
                    refused(() -> db.writes().replace("harbour", Map.of("accounting.port", "21814"), version, "t")),
                    refused(() -> db.writes().delete("harbour", version, "t")),
                    refused(() -> db.writes().rotate("harbour", Duration.ofHours(1), "t")),
                    refused(() -> db.writes().endOverlap("harbour", "t")));
            assertThat(refusals).allSatisfy(r -> {
                assertThat(r.status).isEqualTo(503);
                assertThat(r.getMessage())
                        .as("where the database is and who connects go to the log, not into the answer")
                        .doesNotContain("db-7")
                        .doesNotContain("radius");
            });
            assertThat(memory.rows).containsOnlyKeys("harbour");
            assertThat(memory.rows.get("harbour").version()).isEqualTo(version);
            assertThat(db.names()).as("what runs is what ran").containsExactly("harbour");
            assertThat(reloads).as("nothing was reloaded").hasSize(reloaded);

            memory.unreachable = null;
            assertThat(db.writes()
                            .replace("harbour", Map.of("accounting.port", "21814"), version, "t")
                            .version())
                    .isGreaterThan(version);
        }
    }

    /** Another server changes or deletes the row after this one read it and before it writes: no lost update. */
    @Test
    void aRowChangedOrDeletedBetweenTheReadAndTheWriteIsNotOverwritten() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            long version = db.writes()
                    .create("harbour", Map.of("accounting.port", "21813"), "t")
                    .version();
            memory.beforeReplace = () -> {
                ConfigRow r = memory.rows.get("harbour");
                memory.rows.put(
                        "harbour",
                        new ConfigRow(
                                "harbour",
                                Map.of("accounting.port", "21899"),
                                r.version() + 100,
                                null,
                                null,
                                null,
                                null));
            };
            ConfigWrites.Refused changed =
                    refused(() -> db.writes().replace("harbour", Map.of("accounting.port", "21814"), version, "t"));
            assertThat(changed.status).isEqualTo(412);
            assertThat(changed.getMessage()).contains("changed meanwhile");
            assertThat(memory.rows.get("harbour").settings()).containsEntry("accounting.port", "21899");

            long now = memory.rows.get("harbour").version();
            memory.beforeReplace = () -> memory.rows.remove("harbour");
            assertThat(refused(() -> db.writes().replace("harbour", Map.of("accounting.port", "21814"), now, "t"))
                            .status)
                    .as("deleted meanwhile")
                    .isEqualTo(404);
        }
    }

    @Test
    void aSecondRotationWaitsForTheOverlapToEnd() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            db.writes().create("harbour", Map.of("accounting.port", "21813", "catch-all.address", "10.0.0.0/24"), "t");
            db.writes().rotate("harbour", Duration.ofHours(1), "t");
            ConfigWrites.Refused again = refused(() -> db.writes().rotate("harbour", Duration.ofHours(1), "t"));
            assertThat(again.status).isEqualTo(409);
            assertThat(again.getMessage()).contains("end that overlap first");
            db.writes().endOverlap("harbour", "t");
            assertThat(db.writes().rotate("harbour", Duration.ofHours(1), "t").secret())
                    .isNotNull();
        }
    }

    @Test
    void anApiTokenBelongsInTheFile() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            ConfigWrites.Refused token = refused(() -> db.writes()
                    .create("harbour", Map.of("accounting.port", "21813", "api.token", "a-token-of-sixteen+"), "t"));
            assertThat(token.status).isEqualTo(422);
            assertThat(token.problems.getFirst().field()).isEqualTo("api.token");
        }
    }

    @Test
    void aReloadThatFailsOtherwiseIsARefusalNotALostAnswer() throws Exception {
        try (ConfigDatabase db = new ConfigDatabase(memory, Duration.ofSeconds(5), seal)) {
            db.atStart(FILE, Duration.ofSeconds(1), ServerMain::check);
            db.start(c -> {
                if (c.has("virtual-server.harbour.accounting.port")) {
                    throw new IllegalStateException("a store plug-in failed");
                }
                return "ok";
            });
            ConfigWrites.Written w = db.writes().create("harbour", Map.of("accounting.port", "21813"), "t");
            assertThat(w.refusal()).isEqualTo("the reload failed: IllegalStateException");
            assertThat(db.refusal("harbour")).isEqualTo(w.refusal());
            assertThat(db.row("harbour")).as("stored: GET shows it with why").isNotNull();
        }
    }

    @Test
    void aFileReloadThatNowDefinesARowsNameKeepsTheFiles() throws Exception {
        memory.rows.put("lounge", new ConfigRow("lounge", Map.of("accounting.port", "21833"), 1));
        try (ConfigDatabase db = started(seal)) {
            assertThat(db.names()).containsExactly("lounge");
            db.reloadFile(FILE.with(Map.of("virtual-server.lounge.accounting.port", "21834")), c -> {
                ServerMain.check(c);
                reloads.add(c);
                return "ok";
            });
            assertThat(reloads.getLast().string("virtual-server.lounge.accounting.port"))
                    .as("the file wins")
                    .isEqualTo("21834");
            assertThat(db.names()).isEmpty();
            assertThat(db.refusal("lounge")).contains("defined in the configuration file too");
        }
    }

    @Test
    void secretsAreNeverShownUnlessTheyOnlySayWhereTheyComeFrom() {
        assertThat(VirtualServersApi.redacted(Map.of(
                        "auth.store.db.password", "hunter2",
                        "auth.store.db.url", "jdbc:postgresql://db/radius",
                        "proxy.home.a.secret", "${env:HOME_A}",
                        "auth.eap.tls.key", "/etc/key.pem",
                        "auth.cui.key", "a-cui-key",
                        "api.token", "abcdefghijklmnop")))
                .containsEntry("auth.store.db.password", "(hidden)")
                .containsEntry("auth.store.db.url", "jdbc:postgresql://db/radius")
                .containsEntry("proxy.home.a.secret", "${env:HOME_A}")
                .containsEntry("auth.eap.tls.key", "/etc/key.pem") // a file's path, not a secret
                .containsEntry("auth.cui.key", "(hidden)")
                .containsEntry("api.token", "(hidden)");
    }

    @Test
    void aRowSealedForAnotherVirtualServerIsRefusedNotOpened() throws Exception {
        memory.rows.put(
                "harbour",
                new ConfigRow(
                        "harbour",
                        Map.of("accounting.port", "21813", "catch-all.address", "10.0.0.1"),
                        1,
                        null,
                        Base64.getEncoder().encodeToString(seal.seal("marina", "x")),
                        null,
                        null));
        try (ConfigDatabase db = started(seal)) {
            assertThat(db.names()).isEmpty();
            io.radiusward.common.management.JsonWriter json = new io.radiusward.common.management.JsonWriter();
            db.writeState(json);
            assertThat(json.finish()).contains("\"harbour\":\"the secret does not open");
        }
    }

    /**
     * A virtual server's secret settings (V6e): sealed apart, bound to it and the key, opened into its properties;
     * never in clear in its settings; kept unless named, removed by a {@code null}.
     */
    @Test
    void secretSettingsAreSealedApartAndOpenedForTheServers() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            ConfigWrites.Refused plain = refused(() -> db.writes()
                    .create("harbour", Map.of("accounting.port", "21813", "auth.store.db.password", "hunter2"), "t"));
            assertThat(plain.status).isEqualTo(422);
            assertThat(plain.problems.getFirst().field()).isEqualTo("auth.store.db.password");
            assertThat(plain.problems.getFirst().message()).contains("send it in secrets");
            assertThat(memory.rows).as("nothing stored").isEmpty();

            db.writes()
                    .create(
                            "harbour",
                            Map.of("accounting.port", "21813", "auth.store.db.url", "jdbc:postgresql://db/radius"),
                            Map.of("auth.store.db.password", "hunter2", "proxy.home.a.secret", "home-a"),
                            "t");
            ConfigRow row = memory.rows.get("harbour");
            assertThat(row.settings()).doesNotContainKey("auth.store.db.password");
            assertThat(row.secrets()).containsOnlyKeys("auth.store.db.password", "proxy.home.a.secret");
            assertThat(new String(
                            java.util.Base64.getDecoder().decode(row.secrets().get("auth.store.db.password"))))
                    .as("sealed, not in clear")
                    .doesNotContain("hunter2");
            assertThat(reloads.getLast().string("virtual-server.harbour.auth.store.db.password"))
                    .as("opened for the servers")
                    .isEqualTo("hunter2");

            // a replace keeps the secrets it does not name, sets the ones it does, and a null removes one
            java.util.Map<String, String> change = new java.util.HashMap<>();
            change.put("auth.store.db.password", "correct-horse");
            change.put("proxy.home.a.secret", null);
            db.writes()
                    .replace(
                            "harbour",
                            Map.of("accounting.port", "21813", "auth.store.db.url", "jdbc:postgresql://db/radius"),
                            change,
                            row.version(),
                            "t");
            assertThat(memory.rows.get("harbour").secrets()).containsOnlyKeys("auth.store.db.password");
            assertThat(reloads.getLast().string("virtual-server.harbour.auth.store.db.password"))
                    .isEqualTo("correct-horse");
            assertThat(reloads.getLast().has("virtual-server.harbour.proxy.home.a.secret"))
                    .isFalse();
            long version = memory.rows.get("harbour").version();
            db.writes()
                    .replace(
                            "harbour",
                            Map.of("accounting.port", "21813", "auth.store.db.url", "jdbc:postgresql://db/other"),
                            version,
                            "t");
            assertThat(reloads.getLast().string("virtual-server.harbour.auth.store.db.password"))
                    .as("kept by a write that does not name it")
                    .isEqualTo("correct-horse");

            ConfigWrites.Refused notSecret = refused(() -> db.writes()
                    .create("pier", Map.of("accounting.port", "21833"), Map.of("accounting.port", "1"), "t"));
            assertThat(notSecret.problems.getFirst().field()).isEqualTo("secrets.accounting.port");
            assertThat(refused(() -> db.writes()
                            .create(
                                    "pier",
                                    Map.of("accounting.port", "21833", "auth.store.db.password", "${env:PIER_DB}"),
                                    "t")))
                    .as("a reference to where it comes from is no secret")
                    .isNull();
        }
    }

    @Test
    void aSecretSettingSealedForAnotherVirtualServerIsRefusedNotOpened() throws Exception {
        String sealedForHarbour = java.util.Base64.getEncoder()
                .encodeToString(seal.seal(
                        ConfigRowProperties.virtualServerBinding("harbour", "auth.store.db.password"), "hunter2"));
        ConfigRow moved = new ConfigRow("pier", Map.of("accounting.port", "21833"), 1)
                .withSecrets(Map.of("auth.store.db.password", sealedForHarbour));
        assertThatThrownBy(() -> new ConfigRowProperties(seal).of(moved, FILE))
                .as("bound to harbour and its key: copied to pier it does not open")
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("the secret does not open: another key, or another virtual server's");
        assertThatThrownBy(() -> new ConfigRowProperties(seal)
                        .of(
                                new ConfigRow("pier", Map.of("accounting.port", "21833"), 1)
                                        .withSecrets(Map.of("auth.store.db.url", sealedForHarbour)),
                                FILE))
                .hasMessageContaining("not a secret setting");
    }

    @Test
    void aStoreCheckUsesThePasswordSealedForThatStoreOnly() throws Exception {
        try (ConfigDatabase db = started(seal)) {
            db.writes()
                    .create(
                            "harbour",
                            Map.of("accounting.port", "21813"),
                            Map.of("auth.store.db.password", "hunter2", "auth.store.other.password", "not-this"),
                            "t");
            assertThat(VirtualServersApi.sealedSecrets(db, "harbour", "db"))
                    .containsExactly(Map.entry("password", "hunter2"));
            assertThat(VirtualServersApi.sealedSecrets(db, "harbour", "none")).isEmpty();
            assertThat(VirtualServersApi.sealedSecrets(db, "nope", "db")).isEmpty();
        }
    }
}

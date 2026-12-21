/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.common.management.JsonWriter;
import java.sql.SQLException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/** ADR 0074, V6a: rows applied as a reload, one bad row keeping only its own virtual server as it was. */
class ConfigDatabaseTest {

    private static final Config FILE = Config.of(Map.of(
            "virtual-server.marina.accounting.port", "21823",
            "nas.local.address", "127.0.0.1",
            "nas.local.secret", "s",
            "nas.hotel.address", "10.0.0.1",
            "nas.hotel.secret", "s",
            "nas.hotel.virtual-server", "harbour")); // a virtual server of the database

    /** Rows a test sets; {@code null}: the database cannot be read. */
    private List<ConfigRow> rows = new ArrayList<>();

    private final List<Config> reloads = new ArrayList<>();

    private final ConfigSource source = () -> {
        if (rows == null) {
            throw new SQLException("connection refused");
        }
        return List.copyOf(rows);
    };

    /** A reload that validates as a start does, and keeps what it was given. */
    private String reload(Config c) {
        ServerMain.check(c);
        reloads.add(c);
        return "ok";
    }

    private static ConfigRow row(String name, long version, String... kv) {
        Map<String, String> settings = new java.util.TreeMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            settings.put(kv[i], kv[i + 1]);
        }
        return new ConfigRow(name, settings, version);
    }

    private static String state(ConfigDatabase db) {
        JsonWriter json = new JsonWriter();
        db.writeState(json);
        return json.finish();
    }

    @Test
    void aStartTakesTheRowsThatValidateAndTheFileNamesAVirtualServerOfTheDatabase() {
        rows.add(row("harbour", 1, "accounting.port", "21813"));
        rows.add(row("marina", 2, "accounting.port", "21899"));
        rows.add(row("pier", 3, "accounting.port", "not-a-port"));
        ConfigDatabase db = new ConfigDatabase(source, Duration.ofSeconds(5));
        Config start = db.atStart(FILE, Duration.ofSeconds(1), ServerMain::check);
        assertThat(start.string("virtual-server.harbour.accounting.port")).isEqualTo("21813");
        assertThat(start.string("virtual-server.marina.accounting.port"))
                .as("the file's wins")
                .isEqualTo("21823");
        assertThat(start.has("virtual-server.pier.accounting.port"))
                .as("a bad row is left out")
                .isFalse();
        assertThat(NasRegistry.from(start)
                        .virtualServerOf(NasRegistry.from(start).clients().stream()
                                .filter(c -> c.name().equals("hotel"))
                                .findFirst()
                                .orElseThrow()))
                .as("the file's entry belongs to the database's harbour")
                .isPositive();
        assertThat(db.names()).containsExactly("harbour");
        assertThat(state(db))
                .contains("\"rows\":3,\"applied\":1")
                .contains("\"marina\":\"virtual-server.marina: defined in the configuration file too")
                .contains("\"pier\":\"virtual-server.pier.accounting.port");
    }

    @Test
    void registeredDevicesAreReadAtEachPollAndKeptWhenTheDatabaseCannotBeRead() {
        java.util.concurrent.atomic.AtomicReference<Object> registered =
                new java.util.concurrent.atomic.AtomicReference<>(List.of(
                        new NasDevices.Registration("hotel", "a483e7001122", "lobby", "registered", null, "t")));
        ConfigStore store = (ConfigStore) java.lang.reflect.Proxy.newProxyInstance(
                ConfigStore.class.getClassLoader(), new Class<?>[] {ConfigStore.class}, (proxy, method, args) -> {
                    switch (method.getName()) {
                        case "read" -> {
                            return List.of();
                        }
                        case "registrations" -> {
                            if (registered.get() instanceof java.sql.SQLException e) {
                                throw e;
                            }
                            return registered.get();
                        }
                        case "hashCode" -> {
                            return 1;
                        }
                        case "equals" -> {
                            return proxy == args[0];
                        }
                        default -> {
                            return null;
                        }
                    }
                });
        ConfigDatabase db = new ConfigDatabase(store, Duration.ofSeconds(5));
        NasActivity activity = new NasActivity();
        db.activity(activity, i -> null, Duration.ofDays(1));
        db.refreshDevices();
        assertThat(activity.devices().registrations()).hasSize(1);
        registered.set(new java.sql.SQLException("connection refused"));
        db.refreshDevices();
        assertThat(activity.devices().registrations())
                .as("a database that cannot be read keeps the last ones")
                .hasSize(1);
        registered.set(List.of());
        db.refreshDevices();
        assertThat(activity.devices().registrations())
                .as("read again once it can be")
                .isEmpty();
    }

    @Test
    void aStartWithoutTheDatabaseFailsAfterItsTimeout() {
        rows = null;
        ConfigDatabase db = new ConfigDatabase(source, Duration.ofSeconds(5));
        assertThatThrownBy(() -> db.atStart(FILE, Duration.ZERO, ServerMain::check))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("config.sql.url: the configuration database cannot be read within 0s")
                .hasMessageContaining("connection refused");
    }

    @Test
    void aChangeIsAppliedOnceAndABadOneKeepsOnlyItsOwnVirtualServerAsItWas() {
        rows.add(row("harbour", 1, "accounting.port", "21813"));
        ConfigDatabase db = new ConfigDatabase(source, Duration.ofSeconds(5));
        db.atStart(FILE, Duration.ofSeconds(1), ServerMain::check);

        assertThat(db.check(this::reload)).as("nothing changed").isFalse();
        assertThat(reloads).isEmpty();

        rows.set(0, row("harbour", 4, "accounting.port", "21814"));
        rows.add(row("lounge", 5, "accounting.port", "21833"));
        assertThat(db.check(this::reload)).isTrue();
        assertThat(reloads).hasSize(1);
        assertThat(reloads.getLast().string("virtual-server.harbour.accounting.port"))
                .isEqualTo("21814");
        assertThat(db.names()).containsExactly("harbour", "lounge");

        // harbour broken, lounge moved: lounge's change goes in, harbour stays at version 4
        rows.set(0, row("harbour", 6, "accounting.port", "not-a-port"));
        rows.set(1, row("lounge", 7, "accounting.port", "21834"));
        reloads.clear();
        assertThat(db.check(this::reload)).isTrue();
        Config now = reloads.getLast();
        assertThat(now.string("virtual-server.harbour.accounting.port")).isEqualTo("21814");
        assertThat(now.string("virtual-server.lounge.accounting.port")).isEqualTo("21834");
        assertThat(state(db)).contains("\"harbour\":\"virtual-server.harbour.accounting.port");
        assertThat(db.names()).as("harbour's version 4 stays in use").containsExactly("harbour", "lounge");

        // a removed row: its virtual server goes
        rows.remove(1);
        reloads.clear();
        assertThat(db.check(this::reload)).isTrue();
        assertThat(reloads.getLast().has("virtual-server.lounge.accounting.port"))
                .isFalse();
        assertThat(db.names()).containsExactly("harbour");
    }

    @Test
    void aDatabaseThatCannotBeReadKeepsEverythingAndIsReported() {
        rows.add(row("harbour", 1, "accounting.port", "21813"));
        ConfigDatabase db = new ConfigDatabase(source, Duration.ofSeconds(5));
        db.atStart(FILE, Duration.ofSeconds(1), ServerMain::check);
        rows = null;
        assertThat(db.check(this::reload)).isFalse();
        assertThat(db.names()).containsExactly("harbour");
        assertThat(state(db))
                .contains("\"error\":\"" + ConfigDatabase.UNREADABLE + "\"")
                .as("the database's own message (host, user) stays in the log")
                .doesNotContain("connection refused");
        rows = new ArrayList<>(List.of(row("harbour", 1, "accounting.port", "21813")));
        assertThat(db.check(this::reload)).as("back, unchanged").isFalse();
        assertThat(state(db)).doesNotContain("\"error\"");
    }

    @Test
    void aFileReloadKeepsTheRowsInUse() {
        rows.add(row("harbour", 1, "accounting.port", "21813"));
        ConfigDatabase db = new ConfigDatabase(source, Duration.ofSeconds(5));
        db.atStart(FILE, Duration.ofSeconds(1), ServerMain::check);
        db.reloadFile(FILE.with(Map.of("nas.local.secret", "t")), this::reload);
        assertThat(reloads.getLast().string("virtual-server.harbour.accounting.port"))
                .isEqualTo("21813");
        assertThat(reloads.getLast().string("nas.local.secret")).isEqualTo("t");
    }

    @Test
    void aRowIsAboutTheVirtualServerItsMessageNames() {
        assertThat(ConfigRowProperties.rowOf("virtual-server.harbour.auth.port: required", java.util.Set.of("harbour")))
                .isEqualTo("harbour");
        assertThat(ConfigRowProperties.rowOf("virtual-server.harbour-2: no", java.util.Set.of("harbour")))
                .isNull();
        assertThat(ConfigRowProperties.rowOf(
                        "virtual-server.pier.accounting.port: UDP port 21813 is already taken by"
                                + " virtual-server.harbour.accounting.port",
                        new java.util.TreeSet<>(java.util.Set.of("harbour", "pier"))))
                .as("the key at fault comes first: pier's, though harbour sorts first")
                .isEqualTo("pier");
        assertThat(ConfigRowProperties.rowOf("nas.x.secret: required", java.util.Set.of("harbour")))
                .isNull();
        assertThat(ConfigRowProperties.rowOf(null, java.util.Set.of("harbour"))).isNull();
    }

    /**
     * A poll reads the rows outside the lock, so a slow database never holds up {@code /state}. A read taken before a
     * change but applied after it must not undo the change: here the poll read lounge, the API then deleted it and
     * applied that at once, and only then did the poll's read come to be applied.
     */
    @Test
    void aReadTakenBeforeAChangeIsNotAppliedAfterIt() throws Exception {
        java.util.concurrent.CountDownLatch read = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicBoolean holdNext = new java.util.concurrent.atomic.AtomicBoolean();
        ConfigSource slow = () -> {
            List<ConfigRow> now = source.read();
            if (holdNext.getAndSet(false)) { // the poll's read: done, but slow to come back
                read.countDown();
                try {
                    go.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            return now;
        };
        rows.add(row("harbour", 1, "accounting.port", "21813")); // the file's NAS entry hotel names it
        rows.add(row("lounge", 2, "accounting.port", "21833"));
        ConfigDatabase db = new ConfigDatabase(slow, Duration.ofSeconds(5));
        db.atStart(FILE, Duration.ofSeconds(1), ServerMain::check);
        assertThat(db.names()).contains("lounge");

        holdNext.set(true);
        Thread poll = new Thread(() -> db.check(this::reload)); // reads lounge, then waits
        poll.start();
        read.await();
        rows.removeIf(r -> r.name().equals("lounge")); // the API deletes lounge
        assertThat(db.check(this::reload)).as("the deletion, applied at once").isTrue();
        assertThat(db.names()).doesNotContain("lounge");

        go.countDown(); // the poll's read, taken before the deletion, comes back now
        poll.join();
        assertThat(db.names()).as("not brought back by the stale read").doesNotContain("lounge");
    }

    /** A row a reload refused (its port taken) stays refused at a SIGHUP; the file's change is applied all the same. */
    @Test
    void aRefusedRowDoesNotFailAFileReload() {
        rows.add(row("harbour", 1, "accounting.port", "21813"));
        rows.add(row("pier", 2, "accounting.port", "21813")); // harbour's port
        ConfigDatabase db = new ConfigDatabase(source, Duration.ofSeconds(5));
        db.atStart(FILE, Duration.ofSeconds(1), ServerMain::check);
        assertThat(db.names()).containsExactly("harbour");

        String summary = db.reloadFile(FILE.with(Map.of("nas.local.secret", "t")), this::reload);
        assertThat(summary).isEqualTo("ok");
        Config last = reloads.getLast();
        assertThat(last.string("nas.local.secret"))
                .as("the file's change applied")
                .isEqualTo("t");
        assertThat(last.has("virtual-server.pier.accounting.port")).isFalse();
        assertThat(db.names()).containsExactly("harbour");
        assertThat(state(db)).contains("\"pier\":\"virtual-server.pier.accounting.port");
    }

    /** A row refused for something other than its settings is tried again at the next check, unchanged. */
    @Test
    void aTemporaryRefusalIsTriedAgainAtTheNextCheck() {
        rows.add(row("harbour", 1, "accounting.port", "21813")); // hotel's, which the file names
        ConfigDatabase db = new ConfigDatabase(source, Duration.ofSeconds(5));
        db.atStart(FILE, Duration.ofSeconds(1), ServerMain::check);
        rows.add(row("lounge", 1, "accounting.port", "21830"));
        rows.add(row("pier", 2, "accounting.port", "not-a-port")); // a bad row: the reload goes one at a time
        boolean[] storeDown = {true};
        Function<Config, String> flaky = c -> {
            if (storeDown[0] && c.has("virtual-server.lounge.accounting.port")) {
                throw new IllegalStateException("its store would not open"); // not a mistake in its settings
            }
            return reload(c);
        };
        db.check(flaky);
        assertThat(db.names()).containsExactly("harbour");
        assertThat(state(db)).contains("\"lounge\":\"the reload failed: IllegalStateException");

        storeDown[0] = false;
        assertThat(db.check(flaky))
                .as("tried again: nothing changed in the rows")
                .isTrue();
        assertThat(db.names()).containsExactlyInAnyOrder("harbour", "lounge");
    }

    /** One check: alpha takes the port zulu leaves; one pass refuses alpha before zulu moves, the next takes it. */
    @Test
    void aRowWaitingForAnothersPortGetsInInTheSameCheck() {
        rows.add(row("harbour", 1, "accounting.port", "21813")); // hotel's, which the file names
        rows.add(row("zulu", 1, "accounting.port", "21850"));
        ConfigDatabase db = new ConfigDatabase(source, Duration.ofSeconds(5));
        db.atStart(FILE, Duration.ofSeconds(1), ServerMain::check);
        rows.removeIf(r -> r.name().equals("zulu"));
        rows.add(row("alpha", 2, "accounting.port", "21850")); // zulu's, which zulu leaves
        rows.add(row("zulu", 3, "accounting.port", "21851"));
        rows.add(row("pier", 4, "accounting.port", "not-a-port")); // refused on its own: so one at a time
        assertThat(db.check(this::reload)).isTrue();
        assertThat(db.names()).containsExactlyInAnyOrder("alpha", "harbour", "zulu");
        Config last = reloads.getLast();
        assertThat(last.string("virtual-server.alpha.accounting.port")).isEqualTo("21850");
        assertThat(last.string("virtual-server.zulu.accounting.port")).isEqualTo("21851");
    }
}

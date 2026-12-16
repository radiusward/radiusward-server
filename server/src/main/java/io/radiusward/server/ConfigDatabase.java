/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.export.SqlMigrations;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Virtual servers from the configuration database (ADR 0074, V6a): rows of {@code radiusward_config.virtual_server},
 * each the keys a file's {@code virtual-server.<name>.*} would have, read by the same parser and applied as a reload
 * does. Every {@code config.sql.poll} the rows are read again; a change is applied with the configuration file's
 * settings, the file winning: a name defined there is refused here.
 *
 * <p>A row that does not validate keeps the virtual server as it was (absent, if it never validated): it is logged
 * once per version and reported in {@code /state}. An unreachable database keeps everything as it is.
 */
final class ConfigDatabase implements AutoCloseable {

    private static final Logger LOG = LogManager.getLogger(ConfigDatabase.class);

    /** The schema the tables live in, apart from a sink's tables in the same database. */
    static final String SCHEMA = "radiusward_config";

    /** One row: its name, its settings (keys without the {@code virtual-server.<name>.} prefix), its version. */
    record Row(String name, Map<String, String> settings, long version, String problem) {

        Row {
            settings = Map.copyOf(settings);
        }

        Row(String name, Map<String, String> settings, long version) {
            this(name, settings, version, null);
        }
    }

    /** Where the rows come from: the database, or a test's list. */
    interface Source extends AutoCloseable {
        /** Every row in name order; throws when the database cannot be read. */
        List<Row> read() throws SQLException;

        @Override
        default void close() {}
    }

    private final Source source;
    private final Duration poll;
    private Config file;
    /** The rows in use by name: the last version of each that validated. */
    private Map<String, Row> applied = new TreeMap<>();
    /** Why a row is not in use, or only an older version of it, by name. */
    private Map<String, String> refused = new TreeMap<>();
    /** The rows as last read: nothing is reloaded while they stay the same. */
    private List<Row> lastRead;

    private final Set<String> logged = new TreeSet<>();
    private volatile String error; // the last failure to read, null after a good read
    private volatile Instant lastCheck;
    private java.util.concurrent.ScheduledExecutorService poller;

    ConfigDatabase(Source source, Duration poll) {
        this.source = source;
        this.poll = poll;
    }

    /** {@code null} without {@code config.sql.url}. */
    static ConfigDatabase from(Config config) {
        String url = config.string("config.sql.url", "").trim();
        if (url.isEmpty()) {
            return null;
        }
        return new ConfigDatabase(
                new Jdbc(
                        url,
                        config.string("config.sql.user", ""),
                        config.string("config.sql.password", ""),
                        SqlMigrations.Manage.parse(config.string("config.sql.schema.manage", "auto"))),
                config.positive("config.sql.poll", Duration.ofSeconds(5)));
    }

    /**
     * The configuration to start with: the file's settings and the rows that validate, read within {@code timeout}
     * (the RADIUS server does not start without them: the file's NAS entries may name their virtual servers).
     *
     * @param check builds what a start builds and throws a {@link ConfigException} naming the key that is wrong
     */
    synchronized Config atStart(Config file, Duration timeout, java.util.function.Consumer<Config> check) {
        this.file = file;
        List<Row> rows = readWithin(timeout);
        Map<String, Row> candidates = shaped(rows);
        while (true) {
            Config effective = file.with(properties(candidates));
            try {
                check.accept(effective);
                applied = candidates;
                lastRead = rows;
                return effective;
            } catch (ConfigException e) {
                String name = rowOf(e.getMessage(), candidates.keySet());
                if (name == null) {
                    throw e; // the file's, not a row's
                }
                refuse(name, candidates.get(name).version(), e.getMessage());
                candidates = new TreeMap<>(candidates);
                candidates.remove(name);
            }
        }
    }

    private List<Row> readWithin(Duration timeout) {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (true) {
            try {
                List<Row> rows = source.read();
                error = null;
                lastCheck = Instant.now();
                return rows;
            } catch (SQLException e) {
                error = e.getMessage();
                if (System.nanoTime() - deadline >= 0) {
                    throw new ConfigException("config.sql.url: the configuration database cannot be read within "
                            + timeout.toSeconds() + "s (config.sql.start.timeout): " + e.getMessage());
                }
                LOG.warn("configuration database not readable yet, trying again: {}", e.getMessage());
                try {
                    Thread.sleep(1_000);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    throw new ConfigException("config.sql.url: interrupted while reading the configuration database");
                }
            }
        }
    }

    /** Polls every {@code config.sql.poll}, applying changes with {@code reload}; after {@link #atStart}. */
    void start(Function<Config, String> reload) {
        poller = java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "config-database");
            t.setDaemon(true);
            return t;
        });
        poller.scheduleWithFixedDelay(
                () -> {
                    try {
                        check(reload);
                    } catch (RuntimeException e) {
                        LOG.warn("configuration database check failed: {}", e.toString());
                    }
                },
                poll.toMillis(),
                poll.toMillis(),
                java.util.concurrent.TimeUnit.MILLISECONDS);
    }

    /**
     * Reads the rows and, when they changed, applies them with {@code reload}: all at once, or, when that is refused,
     * one virtual server at a time, so one bad row keeps only its own virtual server as it was.
     *
     * @return whether anything was applied
     */
    synchronized boolean check(Function<Config, String> reload) {
        List<Row> rows;
        try {
            rows = source.read();
        } catch (SQLException e) {
            if (!Objects.equals(error, e.getMessage())) {
                LOG.warn(
                        "configuration database not readable, the virtual servers stay as they are: {}",
                        e.getMessage());
            }
            error = e.getMessage();
            return false;
        }
        if (error != null) {
            LOG.info("configuration database readable again");
        }
        error = null;
        lastCheck = Instant.now();
        if (rows.equals(lastRead)) {
            return false;
        }
        lastRead = rows;
        refused = new TreeMap<>();
        Map<String, Row> wanted = shaped(rows);
        if (wanted.equals(applied)) {
            return false; // only rows that stay refused changed
        }
        try {
            String summary = reload.apply(file.with(properties(wanted)));
            applied = wanted;
            LOG.info("configuration database applied: {}", summary);
            return true;
        } catch (ConfigException e) {
            // one at a time from what runs now: each change kept only if it validates on its own
            Map<String, Row> now = new TreeMap<>(applied);
            Set<String> names = new TreeSet<>(now.keySet());
            names.addAll(wanted.keySet());
            boolean any = false;
            for (String name : names) {
                Row want = wanted.get(name);
                if (Objects.equals(want, now.get(name))) {
                    continue;
                }
                Map<String, Row> trial = new TreeMap<>(now);
                if (want == null) {
                    trial.remove(name);
                } else {
                    trial.put(name, want);
                }
                try {
                    reload.apply(file.with(properties(trial)));
                    now = trial;
                    any = true;
                } catch (ConfigException one) {
                    refuse(name, want == null ? -1 : want.version(), one.getMessage());
                }
            }
            applied = now;
            return any;
        }
    }

    /** A SIGHUP or {@code POST /reload}: the file read again, with the rows in use. */
    synchronized String reloadFile(Config next, Function<Config, String> reload) {
        String summary = reload.apply(next.with(properties(applied)));
        this.file = next;
        return summary;
    }

    /** The rows that have their shape: no name of the file, no nested values. Refusals noted for the others. */
    private Map<String, Row> shaped(List<Row> rows) {
        Set<String> fileNames = new TreeSet<>(VirtualServers.names(file));
        Map<String, Row> out = new TreeMap<>();
        for (Row r : rows) {
            if (r.problem() != null) {
                refuse(r.name(), r.version(), r.problem());
            } else if (fileNames.contains(r.name())) {
                refuse(
                        r.name(),
                        r.version(),
                        "virtual-server." + r.name() + ": defined in the configuration file too;"
                                + " a virtual server lives in one place, the file's is used");
            } else {
                out.put(r.name(), r);
            }
        }
        return out;
    }

    private void refuse(String name, long version, String why) {
        refused.put(name, why);
        if (logged.add(name + "@" + version)) {
            LOG.warn("configuration database: virtual server {} (version {}) not applied: {}", name, version, why);
        }
    }

    /** The name of the row a message is about: one whose {@code virtual-server.<name>.} it names. */
    static String rowOf(String message, Set<String> names) {
        if (message == null) {
            return null;
        }
        for (String name : names) {
            if (message.contains("virtual-server." + name + ".") || message.contains("virtual-server." + name + ":")) {
                return name;
            }
        }
        return null;
    }

    /** The rows' settings as a file would have them: {@code virtual-server.<name>.<key> = value}. */
    static Map<String, String> properties(Map<String, Row> rows) {
        Map<String, String> out = new LinkedHashMap<>();
        rows.values().forEach(r -> r.settings().forEach((k, v) -> out.put("virtual-server." + r.name() + "." + k, v)));
        return out;
    }

    /** The names of the virtual servers in use from the database, in name order. */
    synchronized java.util.SortedSet<String> names() {
        return java.util.Collections.unmodifiableSortedSet(new TreeSet<>(applied.keySet())); // never hash-ordered
    }

    /** For {@code /state}: rows in use, refusals, the last check and read failure. */
    synchronized void writeState(io.radiusward.common.management.JsonWriter json) {
        json.object("configDatabase")
                .field("rows", lastRead == null ? 0 : lastRead.size())
                .field("applied", applied.size())
                .field("lastCheck", lastCheck == null ? "" : lastCheck.toString());
        if (error != null) {
            json.field("error", error);
        }
        if (!refused.isEmpty()) {
            json.object("refused");
            refused.forEach(json::field);
            json.end();
        }
        json.end();
    }

    @Override
    public void close() {
        if (poller != null) {
            poller.shutdownNow();
        }
        source.close();
    }

    /** The rows of {@code radiusward_config.virtual_server} over JDBC, its schema created or checked first. */
    static final class Jdbc implements Source {

        private static final String SELECT = "SELECT v.name, v.version, s.key, s.value #>> '{}', jsonb_typeof(s.value)"
                + " FROM virtual_server v LEFT JOIN LATERAL jsonb_each(v.settings) s ON true ORDER BY v.name, s.key";

        private final String url;
        private final String user;
        private final String password;
        private final SqlMigrations.Manage manage;
        private Connection connection;

        Jdbc(String url, String user, String password, SqlMigrations.Manage manage) {
            this.url = url;
            this.user = user;
            this.password = password;
            this.manage = manage;
        }

        static List<SqlMigrations.Migration> migrations() {
            return SqlMigrations.load(ConfigDatabase.class.getClassLoader(), "io/radiusward/server/config/migrations");
        }

        private Connection connection() throws SQLException {
            if (connection != null && connection.isValid(2)) {
                return connection;
            }
            close();
            Properties props = new Properties();
            if (!user.isEmpty()) {
                props.setProperty("user", user);
            }
            if (!password.isEmpty()) {
                props.setProperty("password", password);
            }
            props.setProperty("ApplicationName", "radiusward-server-config");
            props.setProperty("currentSchema", SCHEMA); // its own schema_version, apart from a sink's
            props.setProperty("connectTimeout", "5");
            props.setProperty("socketTimeout", "10");
            Connection c = DriverManager.getConnection(url, props);
            try {
                if (manage == SqlMigrations.Manage.AUTO) {
                    try (Statement st = c.createStatement()) {
                        st.execute("CREATE SCHEMA IF NOT EXISTS radiusward_config");
                    }
                }
                SqlMigrations.apply(
                        c, migrations(), manage, "SELECT pg_advisory_lock(7102)", "SELECT pg_advisory_unlock(7102)");
            } catch (SQLException | RuntimeException e) {
                c.close();
                throw e;
            }
            connection = c;
            return c;
        }

        @Override
        public List<Row> read() throws SQLException {
            try (PreparedStatement st = connection().prepareStatement(SELECT);
                    ResultSet rs = st.executeQuery()) {
                List<Row> rows = new ArrayList<>();
                String name = null;
                long version = 0;
                Map<String, String> settings = new TreeMap<>();
                String problem = null;
                while (rs.next()) {
                    if (!rs.getString(1).equals(name)) {
                        if (name != null) {
                            rows.add(new Row(name, settings, version, problem));
                        }
                        name = rs.getString(1);
                        version = rs.getLong(2);
                        settings = new TreeMap<>();
                        problem = null;
                    }
                    String key = rs.getString(3);
                    if (key == null) {
                        continue; // no settings
                    }
                    String type = rs.getString(5);
                    if (type.equals("object") || type.equals("array") || type.equals("null")) {
                        problem = "virtual-server." + name + "." + key + ": a string, number or boolean expected, got "
                                + type;
                    } else {
                        settings.put(key, rs.getString(4));
                    }
                }
                if (name != null) {
                    rows.add(new Row(name, settings, version, problem));
                }
                return rows;
            } catch (SQLException e) {
                close(); // connect again next time
                throw e;
            }
        }

        @Override
        public void close() {
            if (connection != null) {
                try {
                    connection.close();
                } catch (SQLException e) {
                    // closing anyway
                }
                connection = null;
            }
        }
    }
}

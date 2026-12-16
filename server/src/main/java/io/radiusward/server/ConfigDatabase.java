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

    /**
     * One row: its name, its settings (keys without the {@code virtual-server.<name>.} prefix), its version; with a
     * catch-all (V6b), its sealed secret and, during a rotation, the previous one with its end (base64, so the row
     * compares by value).
     */
    record Row(
            String name,
            Map<String, String> settings,
            long version,
            String problem,
            String secret,
            String previous,
            Instant previousUntil) {

        Row {
            settings = Map.copyOf(settings);
        }

        Row(String name, Map<String, String> settings, long version, String problem) {
            this(name, settings, version, problem, null, null, null);
        }

        Row(String name, Map<String, String> settings, long version) {
            this(name, settings, version, null);
        }

        /** Never the sealed secrets: they stay out of logs even sealed. */
        @Override
        public String toString() {
            return "Row[" + name + ", version " + version + ", " + settings.keySet() + "]";
        }
    }

    /** Where the rows come from: the database, or a test's list. */
    interface Source extends AutoCloseable {
        /** Every row in name order; throws when the database cannot be read. */
        List<Row> read() throws SQLException;

        @Override
        default void close() {}
    }

    /** A port as a RADIUS server reports it (V6d): a row of {@code server_port_state}. */
    record PortRow(
            int serverId,
            String virtualServer,
            String transport,
            String address,
            int port,
            String state,
            String error,
            Long requestsPerMinute,
            Boolean exposed,
            Instant updatedAt,
            boolean stale) {

        /** A row as a server reports it: not stale. */
        PortRow(
                int serverId,
                String virtualServer,
                String transport,
                String address,
                int port,
                String state,
                String error,
                Long requestsPerMinute,
                Boolean exposed,
                Instant updatedAt) {
            this(
                    serverId,
                    virtualServer,
                    transport,
                    address,
                    port,
                    state,
                    error,
                    requestsPerMinute,
                    exposed,
                    updatedAt,
                    false);
        }
    }

    /** What the API writes (V6c) and the port state (V6d): the database's tables, or a test's maps. */
    interface Store extends Source {
        /** A new row with its version; {@code -1} when the name is taken. */
        long create(String name, Map<String, String> settings, String by, byte[] sealed) throws SQLException;

        /**
         * Row {@code name} replaced if its version is {@code expected}: the new version, {@code -1} when another one
         * changed it since, {@code -2} when it is gone. {@code sealed}: a new secret; {@code dropSecret}: none any more.
         */
        long replace(
                String name, Map<String, String> settings, long expected, String by, byte[] sealed, boolean dropSecret)
                throws SQLException;

        /**
         * Row {@code name} deleted if its version is {@code expected} (its secret goes with it): {@code 0}, {@code -1}
         * when another one changed it since, {@code -2} when it is gone.
         */
        long delete(String name, long expected) throws SQLException;

        /** The secret replaced by {@code sealed}, the old one accepted until {@code until}; false without one. */
        boolean rotate(String name, byte[] sealed, Instant until) throws SQLException;

        /** Only the current secret from now on; false without a secret. */
        boolean endOverlap(String name) throws SQLException;

        /** This RADIUS server's ports, replacing what it wrote before. */
        void ports(int serverId, List<PortRow> rows) throws SQLException;

        /**
         * Every server's ports of {@code virtualServer}, {@code stale} when not reported for {@code stale}: by the
         * database's clock, the one that stamped them, so the servers' clocks need not agree.
         */
        List<PortRow> ports(String virtualServer, Duration stale) throws SQLException;
    }

    /** The settings keys of a catch-all (V6b), turned into its NAS entry. */
    static final String CATCH_ALL = "catch-all.";

    private final Source source;
    private final Duration poll;
    private final SecretSeal seal; // null without config.secrets.key-file: no catch-alls
    private Config file;
    private Function<Config, String> reload;
    /** What a reload refuses before it changes anything (V6c); {@code null}: only the start's checks. */
    private java.util.function.Consumer<Config> reloadCheck;
    /** The rows in use by name: the last version of each that validated. */
    private Map<String, Row> applied = new TreeMap<>();
    /** Why a row is not in use, or only an older version of it, by name. */
    private Map<String, String> refused = new TreeMap<>();
    /** The rows as last read: nothing is reloaded while they stay the same. */
    private List<Row> lastRead;

    /** What readers see without waiting for the lock a slow database may hold: published after every change. */
    private record View(
            java.util.SortedSet<String> names,
            List<Row> rows,
            int applied,
            Map<String, String> refused,
            String error,
            Instant lastCheck) {}

    private volatile View view = new View(new TreeSet<>(), List.of(), 0, Map.of(), null, null);

    private void publish() {
        view = new View(
                java.util.Collections.unmodifiableSortedSet(new TreeSet<>(applied.keySet())),
                lastRead == null ? List.of() : List.copyOf(lastRead),
                applied.size(),
                java.util.Collections.unmodifiableMap(new TreeMap<>(refused)),
                error,
                lastCheck);
    }

    private final Set<String> logged = new TreeSet<>();
    private volatile String error; // the last failure to read, null after a good read
    private volatile Instant lastCheck;
    private java.util.concurrent.ScheduledExecutorService poller;

    ConfigDatabase(Source source, Duration poll) {
        this(source, poll, null);
    }

    ConfigDatabase(Source source, Duration poll, SecretSeal seal) {
        this.source = source;
        this.poll = poll;
        this.seal = seal;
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
                config.positive("config.sql.poll", Duration.ofSeconds(5)),
                SecretSeal.from(config));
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
                publish();
                return effective;
            } catch (ConfigException e) {
                String name = rowOf(e.getMessage(), candidates.keySet());
                if (name == null) {
                    for (Map.Entry<String, String> r : refused.entrySet()) { // a file entry naming a refused row
                        if (e.getMessage().contains("no virtual server " + r.getKey() + ";")) {
                            throw new ConfigException(e.getMessage() + ". " + r.getKey() + " is a virtual server of the"
                                    + " configuration database that was refused: " + r.getValue());
                        }
                    }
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
                error = UNREADABLE;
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

    /** The reload's own checks, run on every write before it is stored (the RADIUS server's {@code checkReload}). */
    synchronized void reloadCheck(java.util.function.Consumer<Config> check) {
        this.reloadCheck = check;
    }

    /** Polls every {@code config.sql.poll}, applying changes with {@code reload}; after {@link #atStart}. */
    void start(Function<Config, String> reload) {
        start(reload, 0, null);
    }

    /**
     * As above, and writes this server's ports ({@code ports}, V6d) after every check.
     *
     * @param ports this server's ports now; {@code null}: none written
     */
    void start(Function<Config, String> reload, int serverId, java.util.function.Supplier<List<PortRow>> ports) {
        synchronized (this) {
            this.reload = reload;
        }
        poller = java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "config-database");
            t.setDaemon(true);
            return t;
        });
        poller.scheduleWithFixedDelay(
                () -> {
                    try {
                        check(reload);
                        if (ports != null && source instanceof Store store) {
                            writePorts(store, serverId, ports.get());
                        }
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
    boolean check(Function<Config, String> reload) {
        List<Row> rows;
        try {
            rows = source.read(); // without this lock: a slow database never holds up /state or the API's reads
        } catch (SQLException e) {
            synchronized (this) {
                if (!Objects.equals(error, UNREADABLE)) {
                    LOG.warn(
                            "configuration database not readable, the virtual servers stay as they are: {}",
                            e.getMessage());
                }
                error = UNREADABLE; // the details (host, user) stay in the log
                publish();
            }
            return false;
        }
        synchronized (this) {
            try {
                return apply(rows, reload);
            } finally {
                publish();
            }
        }
    }

    /** Said in /state and to API clients when the database fails: what failed, never its host or user. */
    static final String UNREADABLE = "the configuration database cannot be read; the RADIUS server's log has why";

    /** A reload's refusal as said to clients: a configuration mistake as it is, anything else by its kind. */
    private static String why(RuntimeException e) {
        return e instanceof ConfigException
                ? e.getMessage()
                : "the reload failed: " + e.getClass().getSimpleName();
    }

    private boolean apply(List<Row> rows, Function<Config, String> reload) {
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
        } catch (RuntimeException e) { // any failure, not only a mistake in the settings: one at a time below
            if (!(e instanceof ConfigException)) {
                LOG.warn("configuration database: the reload failed, trying one virtual server at a time", e);
            }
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
                } catch (RuntimeException one) {
                    refuse(name, want == null ? -1 : want.version(), why(one));
                }
            }
            applied = now;
            return any;
        }
    }

    /**
     * A SIGHUP or {@code POST /reload}: the file read again with the rows as last read, shaped against the new file
     * (a name the file now defines is the file's). A failure keeps everything, the file before included.
     */
    synchronized String reloadFile(Config next, Function<Config, String> reload) {
        Config previous = file;
        Map<String, String> refusedBefore = refused;
        file = next;
        try {
            refused = new TreeMap<>();
            Map<String, Row> wanted = shaped(lastRead == null ? List.of() : lastRead);
            String summary = reload.apply(next.with(properties(wanted)));
            applied = wanted;
            return summary;
        } catch (RuntimeException e) {
            file = previous;
            refused = refusedBefore;
            throw e;
        } finally {
            publish();
        }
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
                try {
                    rowProperties(r); // a catch-all that does not open or is unsafe is refused here
                    out.put(r.name(), r);
                } catch (ConfigException | IllegalArgumentException e) {
                    refuse(r.name(), r.version(), e.getMessage());
                }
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
            if (message.contains("virtual-server." + name + ".")
                    || message.contains("virtual-server." + name + ":")
                    || message.contains("nas." + catchAllEntry(name) + ".")) {
                return name;
            }
        }
        return null;
    }

    /**
     * The rows' settings as a file would have them: {@code virtual-server.<name>.<key> = value}, and a catch-all's NAS
     * entry with its secret opened (V6b).
     */
    Map<String, String> properties(Map<String, Row> rows) {
        Map<String, String> out = new LinkedHashMap<>();
        rows.values().forEach(r -> out.putAll(rowProperties(r)));
        return out;
    }

    /** The NAS entry of virtual server {@code name}'s catch-all. */
    static String catchAllEntry(String name) {
        return name + "-catch-all";
    }

    /**
     * One row as properties. Its {@code catch-all.*} keys become NAS entry {@code <name>-catch-all} of the virtual
     * server: {@code catch-all.address} (one address or network, never all of them), optional {@code .identity} and
     * {@code .vendor}; Message-Authenticator required; the secret opened from its seal.
     */
    private Map<String, String> rowProperties(Row r) {
        Map<String, String> out = new LinkedHashMap<>();
        Map<String, String> catchAll = new TreeMap<>();
        r.settings().forEach((k, v) -> {
            if (k.startsWith(CATCH_ALL)) {
                catchAll.put(k.substring(CATCH_ALL.length()), v);
            } else {
                out.put("virtual-server." + r.name() + "." + k, v);
            }
        });
        if (r.settings().containsKey("api.token")) { // tokens apply at a restart: they live in the file
            throw new ConfigException("virtual-server." + r.name() + ".api.token: set in the configuration file;"
                    + " a token in the database would only take effect at the next restart");
        }
        if (catchAll.isEmpty()) {
            return out;
        }
        String key = "virtual-server." + r.name() + "." + CATCH_ALL;
        for (String k : catchAll.keySet()) {
            if (!Set.of("address", "identity", "vendor").contains(k)) {
                throw new ConfigException(key + k + ": unknown; a catch-all takes address, identity and vendor");
            }
        }
        String address = catchAll.getOrDefault("address", "").trim();
        if (address.isEmpty()) {
            throw new ConfigException(key + "address: required, the source addresses of its NAS devices");
        }
        if (address.endsWith("/0")) {
            throw new ConfigException(key + "address: " + address + " is every address; a catch-all over UDP names"
                    + " the networks its devices send from");
        }
        if (seal == null) {
            throw new ConfigException(key + "address: needs config.secrets.key-file, which seals its secret");
        }
        if (r.secret() == null) {
            throw new ConfigException(
                    key + "address: no secret yet; create or change it through the API, which" + " generates one");
        }
        String entry = "nas." + catchAllEntry(r.name()) + ".";
        if (file != null && file.names("nas").contains(catchAllEntry(r.name()))) {
            throw new ConfigException(
                    key + "address: the configuration file has a NAS entry " + catchAllEntry(r.name()) + " already");
        }
        out.put(entry + "address", address);
        out.put(
                entry + "secret",
                seal.open(r.name(), java.util.Base64.getDecoder().decode(r.secret())));
        out.put(entry + "virtual-server", r.name());
        out.put(entry + "message-authenticator", "required"); // always on a catch-all (ADR 0074)
        if (catchAll.containsKey("identity")) {
            out.put(entry + "identity", catchAll.get("identity"));
        }
        if (catchAll.containsKey("vendor")) {
            out.put(entry + "vendor", catchAll.get("vendor"));
        }
        if (r.previous() != null
                && r.previousUntil() != null
                && r.previousUntil().isAfter(Instant.now())) {
            out.put(
                    entry + "secret.previous",
                    seal.open(r.name(), java.util.Base64.getDecoder().decode(r.previous())));
            out.put(entry + "secret.previous.until", r.previousUntil().toString());
        }
        return out;
    }

    /** The names of the virtual servers in use from the database, in name order. */
    java.util.SortedSet<String> names() {
        return view.names(); // in name order, never hash-ordered; without the lock
    }

    /** A setting and what is wrong with it, for a {@code 422}. */
    record Problem(String field, String message) {}

    /** A write the API refuses: its HTTP status and why. */
    static final class Refused extends Exception {
        final int status;
        final transient List<Problem> problems;

        Refused(int status, String message) {
            this(status, List.of(new Problem("", message)));
        }

        Refused(int status, List<Problem> problems) {
            super(problems.getFirst().message(), null, false, false);
            this.status = status;
            this.problems = List.copyOf(problems);
        }
    }

    /**
     * A row written: its version and, when one was made now, the catch-all's new secret (shown once); after a rotation,
     * when the previous secret stops being accepted.
     */
    record Written(long version, String secret, Instant previousUntil, String refusal) {
        Written(long version, String secret) {
            this(version, secret, null, null);
        }

        /** The same, with why this server did not apply it ({@code null}: applied). */
        Written refused(String why) {
            return new Written(version, secret, previousUntil, why);
        }

        @Override
        public String toString() {
            return "Written[version " + version + "]"; // never the secret
        }
    }

    /** A 503 that says what failed but not the database's host or user: those go to the log. */
    private static Refused unavailable(String what, SQLException e) {
        LOG.warn("configuration database cannot be {}: {}", what, e.getMessage());
        return new Refused(503, "the configuration database cannot be " + what + "; the RADIUS server's log has why");
    }

    private Store store() throws Refused {
        if (source instanceof Store store) {
            return store;
        }
        throw new Refused(409, "this configuration database is read-only");
    }

    /** The row of {@code name} as the database has it now, or {@code null}. */
    private Row fresh(String name) throws SQLException {
        for (Row r : source.read()) {
            if (r.name().equals(name)) {
                return r;
            }
        }
        return null;
    }

    /** The row of {@code name} as last read, for the API; {@code null} for none. */
    Row row(String name) {
        return view.rows().stream()
                .filter(r -> r.name().equals(name))
                .findFirst()
                .orElse(null);
    }

    /** Why row {@code name} is not in use (or only an older version of it), {@code null} when it is. */
    String refusal(String name) {
        return view.refused().get(name);
    }

    /** Whether the configuration file defines virtual server {@code name}: the API never changes it. */
    synchronized boolean inFile(String name) {
        return name.equals(VirtualServers.DEFAULT) || VirtualServers.names(file).contains(name);
    }

    /** Creates virtual server {@code name} (V6c); a catch-all gets a new secret, returned once. */
    synchronized Written create(String name, Map<String, String> settings, String by) throws Refused {
        if (!name.matches("[a-z0-9][a-z0-9-]{0,30}") || name.equals(VirtualServers.DEFAULT)) {
            throw new Refused(
                    422,
                    List.of(new Problem(
                            "name",
                            "lower-case letters, digits and -, at most 31"
                                    + " characters, starting with a letter or digit; default is taken")));
        }
        if (inFile(name)) {
            throw new Refused(409, "virtual server " + name + " is defined in the configuration file");
        }
        Store store = store();
        String secret =
                settings.keySet().stream().anyMatch(k -> k.startsWith(CATCH_ALL)) ? SecretSeal.newSecret() : null;
        validate(name, settings, secret != null);
        long version;
        try {
            version = store.create(name, settings, by, secret == null ? null : seal.seal(name, secret));
        } catch (SQLException e) {
            throw unavailable("written", e);
        }
        if (version < 0) {
            throw new Refused(409, "virtual server " + name + " exists already");
        }
        audit("created", name, version, by, settings.keySet(), secret != null);
        applyNow();
        return applied(name, new Written(version, secret));
    }

    /**
     * Replaces virtual server {@code name}'s settings if its version is still {@code expected} ({@code If-Match});
     * a catch-all added now gets a new secret, one taken away loses its secret.
     */
    synchronized Written replace(String name, Map<String, String> settings, long expected, String by) throws Refused {
        if (inFile(name)) {
            throw new Refused(
                    409,
                    "virtual server " + name + " is defined in the configuration file, which is read-only"
                            + " through the API");
        }
        Store store = store();
        Row current;
        try {
            current = fresh(name);
        } catch (SQLException e) {
            throw unavailable("read", e);
        }
        if (current == null) {
            throw new Refused(404, "no such virtual server");
        }
        if (current.version() != expected) {
            throw new Refused(
                    412,
                    "virtual server " + name + " is at version " + current.version() + ", not " + expected
                            + ": someone changed it; read it again");
        }
        boolean catchAll = settings.keySet().stream().anyMatch(k -> k.startsWith(CATCH_ALL));
        String secret = catchAll && current.secret() == null ? SecretSeal.newSecret() : null;
        validate(name, settings, catchAll);
        long version;
        try {
            version = store.replace(
                    name,
                    settings,
                    expected,
                    by,
                    secret == null ? null : seal.seal(name, secret),
                    !catchAll && current.secret() != null);
        } catch (SQLException e) {
            throw unavailable("written", e);
        }
        if (version == -1) {
            throw new Refused(412, "virtual server " + name + " was changed meanwhile; read it again");
        }
        if (version == -2) {
            throw new Refused(404, "no such virtual server");
        }
        java.util.Set<String> changed = new TreeSet<>(settings.keySet());
        changed.addAll(current.settings().keySet());
        changed.removeIf(k -> Objects.equals(settings.get(k), current.settings().get(k)));
        audit("changed", name, version, by, changed, secret != null);
        applyNow();
        return applied(name, new Written(version, secret));
    }

    /** Deletes virtual server {@code name} and its secret. */
    synchronized void delete(String name, long expected, String by) throws Refused {
        if (inFile(name)) {
            throw new Refused(409, "virtual server " + name + " is defined in the configuration file");
        }
        Map<String, Row> without = new TreeMap<>(applied);
        without.remove(name);
        try { // what still names it (the file's NAS entries) would stop every RADIUS server's next start
            Config effective = file.with(properties(without));
            ServerMain.check(effective);
            if (reloadCheck != null) {
                reloadCheck.accept(effective);
            }
        } catch (ConfigException | IllegalArgumentException e) {
            throw new Refused(409, "virtual server " + name + " is still in use: " + e.getMessage());
        }
        try {
            long deleted = store().delete(name, expected);
            if (deleted == -1) {
                throw new Refused(
                        412, "virtual server " + name + " was changed since version " + expected + "; read it again");
            }
            if (deleted == -2) {
                throw new Refused(404, "no such virtual server");
            }
        } catch (SQLException e) {
            throw unavailable("written", e);
        }
        LOG.info("virtual server {} deleted by {}", name, by);
        applyNow();
    }

    /**
     * A new secret for virtual server {@code name}'s catch-all, returned once; the old one is accepted until
     * {@code overlap} has passed, so its NAS devices can be moved over.
     */
    synchronized Written rotate(String name, Duration overlap, String by) throws Refused {
        if (overlap.isNegative() || overlap.compareTo(Duration.ofDays(30)) > 0) {
            throw new Refused(422, List.of(new Problem("overlap", "from 0s to 30d")));
        }
        Row current = catchAllRow(name);
        if (current.previousUntil() != null && current.previousUntil().isAfter(Instant.now())) {
            throw new Refused(
                    409,
                    "virtual server " + name + ": the previous secret is accepted until "
                            + current.previousUntil()
                            + "; end that overlap first (secret/end-overlap), so devices still on it"
                            + " are not cut off");
        }
        String secret = SecretSeal.newSecret();
        Instant until = Instant.now().plus(overlap).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
        try {
            if (!store().rotate(name, seal.seal(name, secret), until)) {
                throw new Refused(409, "virtual server " + name + " has no catch-all secret");
            }
        } catch (SQLException e) {
            throw unavailable("written", e);
        }
        LOG.info(
                "virtual server {}: catch-all secret rotated by {}, the previous one accepted for {}",
                name,
                by,
                overlap);
        applyNow();
        return applied(name, new Written(current.version(), secret, until, null));
    }

    /** Only the current secret of {@code name}'s catch-all from now on. */
    synchronized void endOverlap(String name, String by) throws Refused {
        catchAllRow(name);
        try {
            store().endOverlap(name);
        } catch (SQLException e) {
            throw unavailable("written", e);
        }
        LOG.info("virtual server {}: the previous catch-all secret ended by {}", name, by);
        applyNow();
    }

    private Row catchAllRow(String name) throws Refused {
        if (inFile(name)) {
            throw new Refused(409, "virtual server " + name + " is defined in the configuration file");
        }
        Row current;
        try {
            current = fresh(name);
        } catch (SQLException e) {
            throw unavailable("read", e);
        }
        if (current == null) {
            throw new Refused(404, "no such virtual server");
        }
        if (current.secret() == null || seal == null) {
            throw new Refused(409, "virtual server " + name + " has no catch-all secret");
        }
        return current;
    }

    /**
     * Checks a row as a start would, with the file and the rows in use: every refusal named by the setting it is
     * about ({@code 422}). A catch-all is checked with a stand-in secret.
     */
    private void validate(String name, Map<String, String> settings, boolean catchAll) throws Refused {
        if (catchAll && seal == null) {
            throw new Refused(
                    422,
                    List.of(new Problem(
                            CATCH_ALL + "address",
                            "needs config.secrets.key-file on the" + " RADIUS servers, which seals its secret")));
        }
        String stand = catchAll ? java.util.Base64.getEncoder().encodeToString(seal.seal(name, "stand-in")) : null;
        Row candidate = new Row(name, settings, 0, null, stand, null, null);
        Map<String, Row> trial = new TreeMap<>(applied);
        trial.put(name, candidate);
        try {
            rowProperties(candidate);
            Config effective = file.with(properties(trial));
            ServerMain.check(effective);
            if (reloadCheck != null) {
                reloadCheck.accept(effective); // what only a restart changes is refused before it is stored
            }
        } catch (ConfigException | IllegalArgumentException e) {
            throw new Refused(422, List.of(problem(name, e.getMessage())));
        }
    }

    /** A refusal's setting, as the row names it ({@code auth.port}), from the key the message starts with. */
    static Problem problem(String name, String message) {
        int colon = message.indexOf(": ");
        String key = colon < 0 ? "" : message.substring(0, colon);
        String own = "virtual-server." + name + ".";
        String entry = "nas." + catchAllEntry(name) + ".";
        if (key.startsWith(own)) {
            key = key.substring(own.length());
        } else if (key.startsWith(entry)) {
            key = CATCH_ALL + key.substring(entry.length());
        }
        return new Problem(key, colon < 0 ? message : message.substring(colon + 2));
    }

    private void audit(
            String what, String name, long version, String by, java.util.Set<String> fields, boolean secret) {
        LOG.info(
                "virtual server {} {} by {} (version {}): {}{}",
                name,
                what,
                by,
                version,
                fields.isEmpty() ? "no settings changed" : "settings " + String.join(", ", fields),
                secret ? "; a new catch-all secret" : ""); // never a value: settings may name secrets' places
    }

    /** {@code w}, saying why this server refused to apply it if it did: stored, but not in use. */
    private Written applied(String name, Written w) {
        if (reload == null) {
            return w;
        }
        if (error != null) {
            return w.refused("stored; " + UNREADABLE + ", so it is not applied here yet");
        }
        String why = refused.get(name);
        return why == null ? w : w.refused(why);
    }

    /** This server applies a write at once; the others at their next check. */
    private void applyNow() {
        if (reload != null) {
            check(reload);
        }
    }

    private String portsError;

    private void writePorts(Store store, int serverId, List<PortRow> rows) {
        try {
            store.ports(serverId, rows);
            portsError = null;
        } catch (SQLException e) {
            if (!Objects.equals(portsError, e.getMessage())) {
                LOG.warn("configuration database: port state not written: {}", e.getMessage());
            }
            portsError = e.getMessage();
        }
    }

    /** Every server's ports of {@code virtualServer}, for the API (V6d); empty without a store. */
    List<PortRow> ports(String virtualServer) throws SQLException {
        return source instanceof Store store ? store.ports(virtualServer, stale()) : List.of();
    }

    /** How old a port row may be before its server counts as no longer reporting: three checks. */
    Duration stale() {
        return poll.multipliedBy(3);
    }

    /** For {@code /state}: rows in use, refusals, the last check and read failure. */
    void writeState(io.radiusward.common.management.JsonWriter json) {
        View v = view;
        json.object("configDatabase")
                .field("rows", v.rows().size())
                .field("applied", v.applied())
                .field("lastCheck", v.lastCheck() == null ? "" : v.lastCheck().toString());
        if (v.error() != null) {
            json.field("error", v.error());
        }
        if (!v.refused().isEmpty()) {
            json.object("refused");
            v.refused().forEach(json::field);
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
    static final class Jdbc implements Store {

        private static final String SELECT = "SELECT v.name, v.version, s.key, s.value #>> '{}', jsonb_typeof(s.value),"
                + " x.secret, x.previous, x.previous_until FROM virtual_server v"
                + " LEFT JOIN virtual_server_secret x ON x.name = v.name"
                + " LEFT JOIN LATERAL jsonb_each(v.settings) s ON true ORDER BY v.name, s.key";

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

        private synchronized Connection connection() throws SQLException {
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

        private static String base64(byte[] b) {
            return b == null ? null : java.util.Base64.getEncoder().encodeToString(b);
        }

        @Override
        public synchronized List<Row> read() throws SQLException {
            try (PreparedStatement st = connection().prepareStatement(SELECT);
                    ResultSet rs = st.executeQuery()) {
                List<Row> rows = new ArrayList<>();
                Row at = null;
                Map<String, String> settings = new TreeMap<>();
                String problem = null;
                while (rs.next()) {
                    if (at == null || !rs.getString(1).equals(at.name())) {
                        if (at != null) {
                            rows.add(withSettings(at, settings, problem));
                        }
                        java.sql.Timestamp until = rs.getTimestamp(8);
                        at = new Row(
                                rs.getString(1),
                                Map.of(),
                                rs.getLong(2),
                                null,
                                base64(rs.getBytes(6)),
                                base64(rs.getBytes(7)),
                                until == null ? null : until.toInstant());
                        settings = new TreeMap<>();
                        problem = null;
                    }
                    String key = rs.getString(3);
                    if (key == null) {
                        continue; // no settings
                    }
                    String type = rs.getString(5);
                    if (type.equals("object") || type.equals("array") || type.equals("null")) {
                        problem = "virtual-server." + at.name() + "." + key + ": a string, number or boolean"
                                + " expected, got " + type;
                    } else {
                        settings.put(key, rs.getString(4));
                    }
                }
                if (at != null) {
                    rows.add(withSettings(at, settings, problem));
                }
                return rows;
            } catch (SQLException e) {
                close(); // connect again next time
                throw e;
            }
        }

        private static Row withSettings(Row r, Map<String, String> settings, String problem) {
            return new Row(r.name(), settings, r.version(), problem, r.secret(), r.previous(), r.previousUntil());
        }

        /** Settings as the JSON object the column holds: every value a string, as the file has them. */
        static String json(Map<String, String> settings) {
            StringBuilder out = new StringBuilder("{");
            new TreeMap<>(settings)
                    .forEach((k, v) -> out.append(out.length() == 1 ? "" : ",")
                            .append(HttpJson.quote(k))
                            .append(':')
                            .append(HttpJson.quote(v)));
            return out.append('}').toString();
        }

        /** Runs {@code work} in one transaction, connecting again next time if it fails. */
        private <T> T transaction(SqlWork<T> work) throws SQLException {
            Connection c = connection();
            c.setAutoCommit(false);
            try {
                T result = work.run(c);
                c.commit();
                return result;
            } catch (SQLException | RuntimeException e) {
                try {
                    c.rollback();
                } catch (SQLException ignored) {
                    // the connection is replaced below
                }
                close();
                throw e;
            } finally {
                if (connection != null) {
                    connection.setAutoCommit(true);
                }
            }
        }

        private interface SqlWork<T> {
            T run(Connection c) throws SQLException;
        }

        private static void putSecret(Connection c, String name, byte[] sealed) throws SQLException {
            try (PreparedStatement st = c.prepareStatement("INSERT INTO virtual_server_secret (name, secret) VALUES"
                    + " (?, ?) ON CONFLICT (name) DO UPDATE SET secret = EXCLUDED.secret, previous = NULL,"
                    + " previous_until = NULL, changed_at = now()")) {
                st.setString(1, name);
                st.setBytes(2, sealed);
                st.executeUpdate();
            }
        }

        @Override
        public synchronized long create(String name, Map<String, String> settings, String by, byte[] sealed)
                throws SQLException {
            return transaction(c -> {
                try (PreparedStatement st = c.prepareStatement("INSERT INTO virtual_server (name, settings, changed_by)"
                        + " VALUES (?, ?::jsonb, ?) ON CONFLICT (name) DO NOTHING RETURNING version")) {
                    st.setString(1, name);
                    st.setString(2, json(settings));
                    st.setString(3, by);
                    try (ResultSet rs = st.executeQuery()) {
                        if (!rs.next()) {
                            return -1L;
                        }
                        long version = rs.getLong(1);
                        if (sealed != null) {
                            putSecret(c, name, sealed);
                        }
                        return version;
                    }
                }
            });
        }

        @Override
        public synchronized long replace(
                String name, Map<String, String> settings, long expected, String by, byte[] sealed, boolean dropSecret)
                throws SQLException {
            return transaction(c -> {
                try (PreparedStatement st = c.prepareStatement("UPDATE virtual_server SET settings = ?::jsonb,"
                        + " version = nextval('virtual_server_version'), changed_at = now(), changed_by = ?"
                        + " WHERE name = ? AND version = ? RETURNING version")) {
                    st.setString(1, json(settings));
                    st.setString(2, by);
                    st.setString(3, name);
                    st.setLong(4, expected);
                    try (ResultSet rs = st.executeQuery()) {
                        if (!rs.next()) {
                            try (PreparedStatement exists =
                                    c.prepareStatement("SELECT 1 FROM virtual_server WHERE name = ?")) {
                                exists.setString(1, name);
                                try (ResultSet e = exists.executeQuery()) {
                                    return e.next() ? -1L : -2L;
                                }
                            }
                        }
                        long version = rs.getLong(1);
                        if (sealed != null) {
                            putSecret(c, name, sealed);
                        } else if (dropSecret) {
                            try (PreparedStatement d =
                                    c.prepareStatement("DELETE FROM virtual_server_secret WHERE name = ?")) {
                                d.setString(1, name);
                                d.executeUpdate();
                            }
                        }
                        return version;
                    }
                }
            });
        }

        @Override
        public synchronized long delete(String name, long expected) throws SQLException {
            return transaction(c -> {
                try (PreparedStatement st =
                        c.prepareStatement("DELETE FROM virtual_server WHERE name = ? AND version = ?")) {
                    st.setString(1, name);
                    st.setLong(2, expected);
                    if (st.executeUpdate() > 0) {
                        return 0L;
                    }
                }
                try (PreparedStatement exists = c.prepareStatement("SELECT 1 FROM virtual_server WHERE name = ?")) {
                    exists.setString(1, name);
                    try (ResultSet e = exists.executeQuery()) {
                        return e.next() ? -1L : -2L;
                    }
                }
            });
        }

        @Override
        public synchronized boolean rotate(String name, byte[] sealed, Instant until) throws SQLException {
            return transaction(c -> {
                try (PreparedStatement st = c.prepareStatement("UPDATE virtual_server_secret SET previous = secret,"
                        + " previous_until = ?, secret = ?, changed_at = now() WHERE name = ?")) {
                    st.setTimestamp(1, java.sql.Timestamp.from(until));
                    st.setBytes(2, sealed);
                    st.setString(3, name);
                    return st.executeUpdate() > 0;
                }
            });
        }

        @Override
        public synchronized boolean endOverlap(String name) throws SQLException {
            return transaction(c -> {
                try (PreparedStatement st = c.prepareStatement("UPDATE virtual_server_secret SET previous = NULL,"
                        + " previous_until = NULL, changed_at = now() WHERE name = ?")) {
                    st.setString(1, name);
                    return st.executeUpdate() > 0;
                }
            });
        }

        @Override
        public synchronized void ports(int serverId, List<PortRow> rows) throws SQLException {
            transaction(c -> {
                try (PreparedStatement d = c.prepareStatement("DELETE FROM server_port_state WHERE server_id = ?"
                        + " OR updated_at < now() - interval '1 day'")) {
                    d.setInt(1, serverId);
                    d.executeUpdate();
                }
                try (PreparedStatement st = c.prepareStatement("INSERT INTO server_port_state (server_id,"
                        + " virtual_server, transport, address, port, state, error, requests_per_minute, exposed)"
                        + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING")) {
                    for (PortRow r : rows) {
                        st.setInt(1, serverId);
                        st.setString(2, r.virtualServer());
                        st.setString(3, r.transport());
                        st.setString(4, r.address());
                        st.setInt(5, r.port());
                        st.setString(6, r.state());
                        st.setString(7, r.error());
                        st.setObject(8, r.requestsPerMinute(), java.sql.Types.BIGINT);
                        st.setObject(9, r.exposed(), java.sql.Types.BOOLEAN);
                        st.addBatch();
                    }
                    st.executeBatch();
                }
                return null;
            });
        }

        @Override
        public synchronized List<PortRow> ports(String virtualServer, Duration stale) throws SQLException {
            try (PreparedStatement st = connection()
                    .prepareStatement("SELECT server_id, virtual_server, transport, address, port, state, error,"
                            + " requests_per_minute, exposed, updated_at,"
                            + " updated_at < now() - make_interval(secs => ?) FROM server_port_state"
                            + " WHERE virtual_server = ? ORDER BY server_id, transport, address, port")) {
                st.setDouble(1, stale.toMillis() / 1000.0);
                st.setString(2, virtualServer);
                try (ResultSet rs = st.executeQuery()) {
                    List<PortRow> out = new ArrayList<>();
                    while (rs.next()) {
                        out.add(new PortRow(
                                rs.getInt(1),
                                rs.getString(2),
                                rs.getString(3),
                                rs.getString(4),
                                rs.getInt(5),
                                rs.getString(6),
                                rs.getString(7),
                                rs.getObject(8) == null ? null : rs.getLong(8),
                                rs.getObject(9) == null ? null : rs.getBoolean(9),
                                rs.getTimestamp(10).toInstant(),
                                rs.getBoolean(11)));
                    }
                    return out;
                }
            } catch (SQLException e) {
                close();
                throw e;
            }
        }

        @Override
        public synchronized void close() {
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

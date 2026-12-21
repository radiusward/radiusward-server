/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.export.SqlMigrations;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Function;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Virtual servers and NAS entries from the configuration database (ADR 0074, V6a; ADR 0075): rows of
 * {@code radiusward_config.virtual_server} and {@code nas_client}, each the keys a file's {@code virtual-server.<name>.*}
 * or {@code nas.<name>.*} would have, read by the same parser and applied as a reload does. Rows are kept by
 * {@link ConfigRow#key()}, so the two kinds never share a name. Every {@code config.sql.poll} the rows are read again; a change is applied with the configuration file's
 * settings, the file winning: a name defined there is refused here.
 *
 * <p>A row that does not validate keeps the virtual server as it was (absent, if it never validated): it is logged
 * once per version and reported in {@code /state}. An unreachable database keeps everything as it is.
 */
final class ConfigDatabase implements AutoCloseable {

    private static final Logger LOG = LogManager.getLogger(ConfigDatabase.class);

    /** The schema the tables live in, apart from a sink's tables in the same database. */
    static final String SCHEMA = "radiusward_config";

    private final ConfigSource source;
    private final Duration poll;
    private final ConfigRowProperties rowProperties;
    private final ConfigWrites writes;
    private Config file;
    private Function<Config, String> reload;
    /** What a reload refuses before it changes anything (V6c); {@code null}: only the start's checks. */
    private java.util.function.Consumer<Config> reloadCheck;
    /** The rows in use by key ({@link ConfigRow#key()}): the last version of each that validated. */
    private Map<String, ConfigRow> applied = new TreeMap<>();
    /** Why a row is not in use, or only an older version of it, by key. */
    private Map<String, String> refused = new TreeMap<>();
    /** The rows as last read: nothing is reloaded while they stay the same. */
    private List<ConfigRow> lastRead;

    /** What readers see without waiting for the lock a slow database may hold: published after every change. */
    private record View(
            java.util.SortedSet<String> names,
            List<ConfigRow> rows,
            int applied,
            Map<String, String> refused,
            String error,
            Instant lastCheck) {}

    private volatile View view = new View(new TreeSet<>(), List.of(), 0, Map.of(), null, null);

    private void publish() {
        view = new View(
                java.util.Collections.unmodifiableSortedSet(new TreeSet<>(applied.keySet())), // keys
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

    ConfigDatabase(ConfigSource source, Duration poll) {
        this(source, poll, null);
    }

    ConfigDatabase(ConfigSource source, Duration poll, SecretSeal seal) {
        this.source = source;
        this.poll = poll;
        this.rowProperties = new ConfigRowProperties(seal);
        this.writes = new ConfigWrites(this, seal);
        this.seal = seal;
    }

    private final SecretSeal seal;

    /** The stored certificates as files (ADR 0076, C2); made at start, once the file names their directory. */
    private StoredCertificateFiles certificates;

    /**
     * The configuration {@code file} and {@code rows} make, its {@code db:<name>} settings resolved to the stored
     * certificates' files.
     */
    synchronized Config effective(Config file, Map<String, ConfigRow> rows) {
        Config named = file.with(rowProperties.properties(rows, file));
        return certificates == null ? named : certificates.resolve(named);
    }

    /** The configuration that runs, as its settings say it: {@code db:<name>} as written, not resolved. */
    synchronized Config named() {
        return file == null ? Config.of(Map.of()) : file.with(rowProperties.properties(applied, file));
    }

    /**
     * The stored certificates read again and their files brought up to date: after a write, so the next write that
     * names one finds it.
     *
     * @return whether a file changed
     */
    synchronized boolean refreshCertificates() throws SQLException {
        return certificates != null && source instanceof ConfigStore store && certificates.update(store.certificates());
    }

    /** {@code null} without {@code config.sql.url}. */
    static ConfigDatabase from(Config config) {
        String url = config.string("config.sql.url", "").trim();
        if (url.isEmpty()) {
            return null;
        }
        return new ConfigDatabase(
                new ConfigJdbc(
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
        List<ConfigRow> rows = readWithin(timeout);
        certificates = StoredCertificateFiles.from(file, seal);
        try {
            refreshCertificates();
        } catch (SQLException e) {
            LOG.warn(
                    "configuration database: the stored certificates cannot be read, settings naming one are"
                            + " refused: {}",
                    e.getMessage());
        }
        Map<String, ConfigRow> candidates = shaped(rows);
        while (true) {
            Config effective = effective(file, candidates);
            try {
                check.accept(effective);
                applied = candidates;
                lastRead = rows;
                publish();
                return effective;
            } catch (ConfigException e) {
                String name = ConfigRowProperties.rowOf(e.getMessage(), candidates.keySet());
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

    private List<ConfigRow> readWithin(Duration timeout) {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (true) {
            try {
                List<ConfigRow> rows = source.read();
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
    void start(Function<Config, String> reload, int serverId, java.util.function.Supplier<List<PortStateRow>> ports) {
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
                        refreshDevices();
                        refreshDrained();
                        if (ports != null && source instanceof ConfigStore store) {
                            writePorts(store, serverId, ports.get());
                            writeActivity(store, serverId);
                            writeTls(store, serverId);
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
        long ticket = reads.incrementAndGet(); // taken before reading: a later ticket reads later rows
        List<ConfigRow> rows;
        List<ConfigStore.StoredCertificate> stored;
        try {
            rows = source.read(); // without this lock: a slow database never holds up /state or the API's reads
            stored = source instanceof ConfigStore store ? store.certificates() : null;
        } catch (SQLException e) {
            synchronized (this) {
                if (!Objects.equals(error, UNREADABLE)) {
                    LOG.warn(
                            "configuration database not readable, its virtual servers and NAS entries stay as they are: {}",
                            e.getMessage());
                }
                error = UNREADABLE; // the details (host, user) stay in the log
                publish();
            }
            return false;
        }
        synchronized (this) {
            if (ticket < appliedRead) {
                return false; // read before rows already applied (a write's, applied at once): stale, never undoes them
            }
            appliedRead = ticket;
            try {
                if (stored != null && certificates != null && certificates.update(stored)) {
                    retry = true; // a row refused for a certificate not stored yet is tried again
                }
                return apply(rows, reload);
            } finally {
                publish();
            }
        }
    }

    /** Tickets of the reads in {@link #check}, in the order they start. */
    private final java.util.concurrent.atomic.AtomicLong reads = new java.util.concurrent.atomic.AtomicLong();

    /** The ticket of the newest read applied; under the lock. */
    private long appliedRead;

    /** Said in /state and to API clients when the database fails: what failed, never its host or user. */
    static final String UNREADABLE = "the configuration database cannot be read; the RADIUS server's log has why";

    /** A reload's refusal as said to clients: a configuration mistake as it is, anything else by its kind. */
    private static String why(RuntimeException e) {
        return e instanceof ConfigException
                ? e.getMessage()
                : "the reload failed: " + e.getClass().getSimpleName();
    }

    private boolean apply(List<ConfigRow> rows, Function<Config, String> reload) {
        if (error != null) {
            LOG.info("configuration database readable again");
        }
        error = null;
        lastCheck = Instant.now();
        if (rows.equals(lastRead) && !retry) {
            return false;
        }
        lastRead = rows;
        refused = new TreeMap<>();
        Map<String, ConfigRow> wanted = shaped(rows);
        if (wanted.equals(applied)) {
            retry = false;
            return false; // only rows that stay refused changed
        }
        try {
            String summary = reload.apply(effective(file, wanted));
            applied = wanted;
            retry = false;
            LOG.info("configuration database applied: {}", summary);
            return true;
        } catch (RuntimeException e) { // any failure, not only a mistake in the settings: one at a time below
            if (!(e instanceof ConfigException)) {
                LOG.warn("configuration database: the reload failed, trying one virtual server at a time", e);
            }
            return oneAtATime(wanted, reload);
        }
    }

    /** Set when a row was refused for something other than its settings: tried again at the next check. */
    private boolean retry;

    /**
     * From what runs now, each wanted change applied on its own and kept only if it reloads; refused otherwise. Passes
     * go on while one applies something, so a row that waits for another (taking the port that one leaves) gets in.
     * A refusal for something other than the settings (a store that would not open, a file missing a moment) is
     * tried again at the next check, though no row changed.
     *
     * @return whether anything was applied
     */
    private boolean oneAtATime(Map<String, ConfigRow> wanted, Function<Config, String> reload) {
        Map<String, ConfigRow> now = new TreeMap<>(applied);
        Map<String, RuntimeException> failed = new TreeMap<>();
        boolean any = false;
        boolean progress = true;
        while (progress) {
            progress = false;
            failed.clear();
            Set<String> names = new TreeSet<>(now.keySet());
            names.addAll(wanted.keySet());
            for (String name : names) {
                ConfigRow want = wanted.get(name);
                if (Objects.equals(want, now.get(name))) {
                    continue;
                }
                Map<String, ConfigRow> trial = new TreeMap<>(now);
                if (want == null) {
                    trial.remove(name);
                } else {
                    trial.put(name, want);
                }
                try {
                    reload.apply(effective(file, trial));
                    now = trial;
                    any = true;
                    progress = true;
                } catch (RuntimeException one) {
                    failed.put(name, one);
                }
            }
        }
        boolean temporary = false;
        for (Map.Entry<String, RuntimeException> f : failed.entrySet()) {
            ConfigRow want = wanted.get(f.getKey());
            refuse(f.getKey(), want == null ? -1 : want.version(), why(f.getValue()));
            temporary |= !(f.getValue() instanceof ConfigException);
        }
        applied = now;
        retry = temporary;
        return any;
    }

    /**
     * A SIGHUP or {@code POST /reload}: the file read again with the rows as last read, shaped against the new file
     * (a name the file now defines is the file's). When they do not reload together, the file goes in with the rows
     * that run now and the others are tried one at a time: a row refused before stays refused, the file is not. A
     * file that does not reload even with the running rows keeps everything, the file before included.
     */
    synchronized String reloadFile(Config next, Function<Config, String> reload) {
        Config previous = file;
        Map<String, String> refusedBefore = refused;
        file = next;
        try {
            refused = new TreeMap<>();
            Map<String, ConfigRow> wanted = shaped(lastRead == null ? List.of() : lastRead);
            try {
                String summary = reload.apply(effective(next, wanted));
                applied = wanted;
                retry = false;
                return summary;
            } catch (RuntimeException together) {
                Map<String, ConfigRow> running = new TreeMap<>(applied);
                running.keySet().retainAll(wanted.keySet()); // a row the file now names is the file's
                String summary = reload.apply(effective(next, running));
                applied = running;
                oneAtATime(wanted, reload);
                return summary;
            }
        } catch (RuntimeException e) {
            file = previous;
            refused = refusedBefore;
            throw e;
        } finally {
            publish();
        }
    }

    /**
     * The rows that have their shape: no name of the file, no nested values; a NAS row no catch-all's entry either.
     * Refusals noted for the others. Keyed by {@link ConfigRow#key()}.
     */
    private Map<String, ConfigRow> shaped(List<ConfigRow> rows) {
        Set<String> fileNames = new TreeSet<>(VirtualServers.names(file));
        Set<String> catchAlls = new TreeSet<>();
        for (ConfigRow r : rows) {
            if (!r.isNas()
                    && r.settings().keySet().stream().anyMatch(k -> k.startsWith(ConfigRowProperties.CATCH_ALL))) {
                catchAlls.add(ConfigRowProperties.catchAllEntry(r.name()));
            }
        }
        Map<String, ConfigRow> out = new TreeMap<>();
        for (ConfigRow r : rows) {
            if (r.problem() != null) {
                refuse(r.key(), r.version(), r.problem());
            } else if (!r.isNas() && fileNames.contains(r.name())) {
                refuse(
                        r.key(),
                        r.version(),
                        "virtual-server." + r.name() + ": defined in the configuration file too;"
                                + " a virtual server lives in one place, the file's is used");
            } else if (r.isNas() && catchAlls.contains(r.name())) {
                refuse(
                        r.key(),
                        r.version(),
                        "nas." + r.name() + ": the NAS entry of a virtual server's catch-all; choose another name");
            } else {
                try {
                    rowProperties.of(r, file); // a secret that does not open, a name of the file: refused here
                    out.put(r.key(), r);
                } catch (ConfigException | IllegalArgumentException e) {
                    refuse(r.key(), r.version(), e.getMessage());
                }
            }
        }
        return out;
    }

    private void refuse(String key, long version, String why) {
        refused.put(key, why);
        if (logged.add(key + "@" + version)) {
            if (key.startsWith(ConfigRow.NAS_KEY)) {
                LOG.warn(
                        "configuration database: NAS entry {} (version {}) not applied: {}",
                        key.substring(ConfigRow.NAS_KEY.length()),
                        version,
                        why);
            } else {
                LOG.warn("configuration database: virtual server {} (version {}) not applied: {}", key, version, why);
            }
        }
    }

    /** The names of the virtual servers in use from the database, in name order. */
    java.util.SortedSet<String> names() {
        java.util.SortedSet<String> out = new TreeSet<>(); // in name order, never hash-ordered; without the lock
        view.names().stream().filter(k -> !k.startsWith(ConfigRow.NAS_KEY)).forEach(out::add);
        return out;
    }

    /** The names of the NAS entries in use from the database, in name order. */
    java.util.SortedSet<String> nasNames() {
        java.util.SortedSet<String> out = new TreeSet<>();
        view.names().stream()
                .filter(k -> k.startsWith(ConfigRow.NAS_KEY))
                .forEach(k -> out.add(k.substring(ConfigRow.NAS_KEY.length())));
        return out;
    }

    /** The virtual server row of {@code name} as last read, for the API; {@code null} for none. */
    ConfigRow row(String name) {
        return view.rows().stream()
                .filter(r -> !r.isNas() && r.name().equals(name))
                .findFirst()
                .orElse(null);
    }

    /** The NAS row of {@code name} as last read, for the API; {@code null} for none. */
    ConfigRow nasRow(String name) {
        return view.rows().stream()
                .filter(r -> r.isNas() && r.name().equals(name))
                .findFirst()
                .orElse(null);
    }

    /** Every NAS row as last read, in name order. */
    List<ConfigRow> nasRows() {
        return view.rows().stream().filter(ConfigRow::isNas).toList();
    }

    /** Why NAS row {@code name} is not in use (or only an older version of it), {@code null} when it is. */
    String nasRefusal(String name) {
        return view.refused().get(ConfigRow.NAS_KEY + name);
    }

    /** Why row {@code name} is not in use (or only an older version of it), {@code null} when it is. */
    String refusal(String name) {
        return view.refused().get(name);
    }

    /** Whether the configuration file defines NAS entry {@code name}: the API never changes it. */
    synchronized boolean nasInFile(String name) {
        return file.names("nas").contains(name);
    }

    /** Whether the configuration file defines virtual server {@code name}: the API never changes it. */
    synchronized boolean inFile(String name) {
        return name.equals(VirtualServers.DEFAULT) || VirtualServers.names(file).contains(name);
    }

    /** This server applies a write at once; the others at their next check. */
    void applyNow() {
        if (reload != null) {
            check(reload);
        }
    }

    /** The API's writes (V6c), checked as a start would check them and applied here at once. */
    ConfigWrites writes() {
        return writes;
    }

    /** The configuration file as last read: the rows are applied with it. */
    Config file() {
        return file;
    }

    /** The rows in use by key ({@link ConfigRow#key()}). */
    Map<String, ConfigRow> applied() {
        return applied;
    }

    /** What a reload refuses before it changes anything; {@code null} before the RADIUS server set it. */
    java.util.function.Consumer<Config> reloadCheck() {
        return reloadCheck;
    }

    /** Whether this server applies the rows (it polls); a test's database may only store them. */
    boolean applying() {
        return reload != null;
    }

    /** Why this server refuses the row of {@code key} now, the last read's failure first; {@code null}: in use. */
    String refusedHere(String key) {
        if (error != null) {
            return "stored; " + UNREADABLE + ", so it is not applied here yet";
        }
        return refused.get(key);
    }

    ConfigSource source() {
        return source;
    }

    ConfigRowProperties rowProperties() {
        return rowProperties;
    }

    private String portsError;

    private NasActivity activity; // this server's NAS activity (ADR 0075); null: none written
    private java.util.function.IntFunction<String> virtualServerNames;
    private Duration activityEvery = Duration.ofSeconds(30);
    private long activityWrittenNanos;
    private boolean activityRestored;
    private String activityError;

    /** Writes {@code activity} every {@code every} with the port state, its virtual servers named by {@code names}. */
    void activity(NasActivity activity, java.util.function.IntFunction<String> names, Duration every) {
        this.activity = activity;
        this.virtualServerNames = names;
        this.activityEvery = every;
    }

    /**
     * This server's NAS activity, every {@code config.sql.activity}: off the packet path, on this thread. Before the
     * first write the server reads back what it wrote before it started, so its totals go on from there; then only
     * entries that changed are written. A failure is logged once and tried again next time: the counters are totals.
     */
    /**
     * A report this server writes to the database for the others' APIs: when it changes and at least every minute, so
     * one that stops shows as stale; a failure logged once until it works again.
     */
    private static final class Reports {
        private final String what;
        private volatile java.util.function.Supplier<Map<String, String>> source;
        private Map<String, String> written;
        private long writtenNanos;
        private boolean error;

        Reports(String what) {
            this.what = what;
        }

        interface Store {
            void write(Map<String, String> reports) throws SQLException;
        }

        void write(Store store) {
            java.util.function.Supplier<Map<String, String>> from = source;
            if (from == null) {
                return;
            }
            Map<String, String> reports = from.get();
            long now = System.nanoTime();
            if (reports.equals(written) && now - writtenNanos < java.util.concurrent.TimeUnit.MINUTES.toNanos(1)) {
                return;
            }
            try {
                store.write(reports);
                written = reports;
                writtenNanos = now;
                if (error) {
                    LOG.info("configuration database: this server's {} written again", what);
                    error = false;
                }
            } catch (SQLException e) {
                if (!error) {
                    LOG.warn("configuration database: this server's {} cannot be written: {}", what, e.getMessage());
                    error = true;
                }
            }
        }
    }

    private final Reports tls = new Reports("TLS state");

    private final Reports proxy = new Reports("proxy state");

    private final Reports loaded = new Reports("loaded state");

    /** Reports what this server has loaded (ADR 0080), at every poll (before {@link #start}). */
    void loaded(java.util.function.Supplier<Map<String, String>> reports) {
        loaded.source = reports;
    }

    /** Every server's reports of what it has loaded, in the database (ADR 0080). */
    List<ConfigStore.TlsStateRow> loadedRows() throws SQLException {
        return source instanceof ConfigStore store ? store.loaded() : List.of();
    }

    /** Reports what {@code inUse} serves, at every poll (before {@link #start}). */
    void tls(java.util.function.Supplier<Map<String, TlsCredentials>> inUse) {
        tls.source = () -> tlsReports(inUse.get());
    }

    /** Reports what this server's proxies do (S13), at every poll (before {@link #start}). */
    void proxy(java.util.function.Supplier<Map<String, String>> reports) {
        proxy.source = reports;
    }

    /** What this server serves, as reports by use: the stored certificates' files named {@code db:<name>}. */
    Map<String, String> tlsReports(Map<String, TlsCredentials> inUse) {
        StoredCertificateFiles files;
        synchronized (this) {
            files = certificates;
        }
        return TlsReport.of(inUse, files == null ? null : files::storedName);
    }

    /** Every server's TLS reports in the database. */
    List<ConfigStore.TlsStateRow> tlsRows() throws SQLException {
        return source instanceof ConfigStore store ? store.tls() : List.of();
    }

    /** Every server's proxy reports in the database (S13). */
    List<ConfigStore.TlsStateRow> proxyRows() throws SQLException {
        return source instanceof ConfigStore store ? store.proxy() : List.of();
    }

    private void writeTls(ConfigStore store, int serverId) {
        tls.write(reports -> store.tls(serverId, reports));
        proxy.write(reports -> store.proxy(serverId, reports));
        loaded.write(reports -> store.loaded(serverId, reports));
    }

    private void writeActivity(ConfigStore store, int serverId) {
        if (activity == null
                || (activityRestored && System.nanoTime() - activityWrittenNanos < activityEvery.toNanos())) {
            return;
        }
        try {
            if (!activityRestored) {
                activity.restore(store.activity(serverId), store.unknownSenders(serverId));
                activity.devices().restore(store.deviceRows(serverId, null));
                activityRestored = true;
            }
            List<NasActivityRows.Activity> changed = activity.changed(serverId);
            store.activity(serverId, changed, activity.unknownRows(serverId, virtualServerNames));
            activity.written(changed);
            List<NasDevices.Row> devices = activity.devices().changed(serverId); // ADR 0077
            store.devices(serverId, devices);
            activity.devices().written(devices);
            activityWrittenNanos = System.nanoTime();
            activityError = null;
        } catch (SQLException e) {
            if (!Objects.equals(activityError, e.getMessage())) {
                LOG.warn("configuration database: NAS activity not written: {}", e.getMessage());
            }
            activityError = e.getMessage();
        }
    }

    /** Every server's NAS activity rows, for the API; empty without a store. */
    List<NasActivityRows.Activity> activityRows() throws SQLException {
        return source instanceof ConfigStore store ? store.activity(-1) : List.of();
    }

    private String devicesError;

    /**
     * The registered and blocked devices read again and given to the running server (ADR 0077, D2): at every poll,
     * and after a write through the API so it applies on this server at once. A database that cannot be read keeps
     * the last ones.
     */
    void refreshDevices() {
        if (activity == null || !(source instanceof ConfigStore store)) {
            return;
        }
        try {
            if (activity.devices().registrations(store.registrations())) {
                LOG.info(
                        "configuration database: {} devices registered or blocked",
                        activity.devices().registrations().size());
            }
            devicesError = null;
        } catch (SQLException e) {
            if (!Objects.equals(devicesError, e.getMessage())) {
                LOG.warn("configuration database: devices not read, the last ones kept: {}", e.getMessage());
            }
            devicesError = e.getMessage();
        }
    }

    private volatile java.util.function.Consumer<java.util.Set<String>> drainedTo;
    private String drainedError;

    /** Where the drained home servers go after each read (ADR 0079): the running server's proxies. */
    void drained(java.util.function.Consumer<java.util.Set<String>> to) {
        this.drainedTo = to;
    }

    /**
     * The drained home servers read again and given to the running server (ADR 0079): at every poll, and after a write
     * through the API so it applies on this server at once. A database that cannot be read keeps the last ones.
     */
    void refreshDrained() {
        java.util.function.Consumer<java.util.Set<String>> to = drainedTo;
        if (to == null || !(source instanceof ConfigStore store)) {
            return;
        }
        try {
            to.accept(store.drainedHomes());
            drainedError = null;
        } catch (SQLException e) {
            if (!Objects.equals(drainedError, e.getMessage())) {
                LOG.warn(
                        "configuration database: drained home servers not read, the last ones kept: {}",
                        e.getMessage());
            }
            drainedError = e.getMessage();
        }
    }

    /** The store, for the devices' writes through the API; {@code null} without one. */
    ConfigStore store() {
        return source instanceof ConfigStore store ? store : null;
    }

    /** Every server's devices behind entry {@code nas} (ADR 0077), for the API; empty without a store. */
    List<NasDevices.Row> deviceRows(String nas) throws SQLException {
        return source instanceof ConfigStore store ? store.deviceRows(-1, nas) : List.of();
    }

    /** Every server's unknown senders of the last day, for the API; empty without a store. */
    List<NasActivityRows.Unknown> unknownSenderRows() throws SQLException {
        return source instanceof ConfigStore store ? store.unknownSenders(-1) : List.of();
    }

    private void writePorts(ConfigStore store, int serverId, List<PortStateRow> rows) {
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
    List<PortStateRow> ports(String virtualServer) throws SQLException {
        return source instanceof ConfigStore store ? store.ports(virtualServer, stale()) : List.of();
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
}

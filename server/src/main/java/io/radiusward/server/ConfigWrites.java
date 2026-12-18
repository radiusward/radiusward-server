/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.TreeSet;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The configuration database's writes through the API (ADR 0074, V6c): a virtual server created, replaced or deleted,
 * a catch-all's secret rotated. Each is checked as a start would check it, with the file and the rows in use, stored
 * with its version ({@code If-Match}) and applied on this server at once; the others apply it at their next check.
 * Writes hold the {@link ConfigDatabase}'s lock, so none runs while the rows are applied.
 */
final class ConfigWrites {

    private static final Logger LOG = LogManager.getLogger(ConfigWrites.class);

    private final ConfigDatabase db;
    private final SecretSeal seal; // null without config.secrets.key-file: no catch-alls

    ConfigWrites(ConfigDatabase db, SecretSeal seal) {
        this.db = db;
        this.seal = seal;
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
    static Refused unavailable(String what, SQLException e) {
        LOG.warn("configuration database cannot be {}: {}", what, e.getMessage());
        return new Refused(503, "the configuration database cannot be " + what + "; the RADIUS server's log has why");
    }

    private ConfigStore store() throws Refused {
        if (db.source() instanceof ConfigStore store) {
            return store;
        }
        throw new Refused(409, "this configuration database is read-only");
    }

    /** The row of {@code name} as the database has it now, or {@code null}. */
    private ConfigRow fresh(String name) throws SQLException {
        for (ConfigRow r : db.source().read()) {
            if (r.name().equals(name)) {
                return r;
            }
        }
        return null;
    }

    /** Creates virtual server {@code name} (V6c); a catch-all gets a new secret, returned once. */
    Written create(String name, Map<String, String> settings, String by) throws Refused {
        synchronized (db) { // one change at a time, and none while the rows are applied
            if (!name.matches("[a-z0-9][a-z0-9-]{0,30}") || name.equals(VirtualServers.DEFAULT)) {
                throw new Refused(
                        422,
                        List.of(new Problem(
                                "name",
                                "lower-case letters, digits and -, at most 31"
                                        + " characters, starting with a letter or digit; default is taken")));
            }
            if (db.inFile(name)) {
                throw new Refused(409, "virtual server " + name + " is defined in the configuration file");
            }
            ConfigStore store = store();
            String secret = settings.keySet().stream().anyMatch(k -> k.startsWith(ConfigRowProperties.CATCH_ALL))
                    ? SecretSeal.newSecret()
                    : null;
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
            db.applyNow();
            return applied(name, new Written(version, secret));
        }
    }

    /**
     * Replaces virtual server {@code name}'s settings if its version is still {@code expected} ({@code If-Match});
     * a catch-all added now gets a new secret, one taken away loses its secret.
     */
    Written replace(String name, Map<String, String> settings, long expected, String by) throws Refused {
        synchronized (db) { // one change at a time, and none while the rows are applied
            if (db.inFile(name)) {
                throw new Refused(
                        409,
                        "virtual server " + name + " is defined in the configuration file, which is read-only"
                                + " through the API");
            }
            ConfigStore store = store();
            ConfigRow current;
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
            boolean catchAll = settings.keySet().stream().anyMatch(k -> k.startsWith(ConfigRowProperties.CATCH_ALL));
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
            changed.removeIf(
                    k -> Objects.equals(settings.get(k), current.settings().get(k)));
            audit("changed", name, version, by, changed, secret != null);
            db.applyNow();
            return applied(name, new Written(version, secret));
        }
    }

    /** Deletes virtual server {@code name} and its secret. */
    void delete(String name, long expected, String by) throws Refused {
        synchronized (db) { // one change at a time, and none while the rows are applied
            if (db.inFile(name)) {
                throw new Refused(409, "virtual server " + name + " is defined in the configuration file");
            }
            Map<String, ConfigRow> without = new TreeMap<>(db.applied());
            without.remove(name);
            try { // what still names it (the file's NAS entries) would stop every RADIUS server's next start
                Config effective = db.file().with(db.rowProperties().properties(without, db.file()));
                ServerMain.check(effective);
                if (db.reloadCheck() != null) {
                    db.reloadCheck().accept(effective);
                }
            } catch (ConfigException | IllegalArgumentException e) {
                throw new Refused(409, "virtual server " + name + " is still in use: " + e.getMessage());
            }
            try {
                long deleted = store().delete(name, expected);
                if (deleted == -1) {
                    throw new Refused(
                            412,
                            "virtual server " + name + " was changed since version " + expected + "; read it again");
                }
                if (deleted == -2) {
                    throw new Refused(404, "no such virtual server");
                }
            } catch (SQLException e) {
                throw unavailable("written", e);
            }
            LOG.info("virtual server {} deleted by {}", name, by);
            db.applyNow();
        }
    }

    /**
     * A new secret for virtual server {@code name}'s catch-all, returned once; the old one is accepted until
     * {@code overlap} has passed, so its NAS devices can be moved over.
     */
    Written rotate(String name, Duration overlap, String by) throws Refused {
        synchronized (db) { // one change at a time, and none while the rows are applied
            if (overlap.isNegative() || overlap.compareTo(Duration.ofDays(30)) > 0) {
                throw new Refused(422, List.of(new Problem("overlap", "from 0s to 30d")));
            }
            ConfigRow current = catchAllRow(name);
            if (current.previousUntil() != null && current.previousUntil().isAfter(Instant.now())) {
                throw new Refused(
                        409,
                        "virtual server " + name + ": the previous secret is accepted until "
                                + current.previousUntil()
                                + "; end that overlap first (secret/end-overlap), so devices still on it"
                                + " are not cut off");
            }
            String secret = SecretSeal.newSecret();
            Instant now = Instant.now();
            Instant until = now.plus(overlap).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
            ConfigStore.Rotation rotation;
            try {
                rotation = store().rotate(name, seal.seal(name, secret), until, now);
            } catch (SQLException e) {
                throw unavailable("written", e);
            }
            if (rotation == ConfigStore.Rotation.NO_SECRET) {
                throw new Refused(409, "virtual server " + name + " has no catch-all secret");
            }
            if (rotation
                    == ConfigStore.Rotation.OVERLAP) { // rotated meanwhile, on another server: its rows not here yet
                db.applyNow();
                throw new Refused(
                        409,
                        "virtual server " + name + ": its secret was rotated just now and the previous one is still"
                                + " accepted; end that overlap first (secret/end-overlap), so devices still on it"
                                + " are not cut off");
            }
            LOG.info(
                    "virtual server {}: catch-all secret rotated by {}, the previous one accepted for {}",
                    name,
                    by,
                    overlap);
            db.applyNow();
            return applied(name, new Written(current.version(), secret, until, null));
        }
    }

    /** Only the current secret of {@code name}'s catch-all from now on. */
    void endOverlap(String name, String by) throws Refused {
        synchronized (db) { // one change at a time, and none while the rows are applied
            catchAllRow(name);
            try {
                store().endOverlap(name);
            } catch (SQLException e) {
                throw unavailable("written", e);
            }
            LOG.info("virtual server {}: the previous catch-all secret ended by {}", name, by);
            db.applyNow();
        }
    }

    private ConfigRow catchAllRow(String name) throws Refused {
        if (db.inFile(name)) {
            throw new Refused(409, "virtual server " + name + " is defined in the configuration file");
        }
        ConfigRow current;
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
                            ConfigRowProperties.CATCH_ALL + "address",
                            "needs config.secrets.key-file on the" + " RADIUS servers, which seals its secret")));
        }
        String stand = catchAll ? java.util.Base64.getEncoder().encodeToString(seal.seal(name, "stand-in")) : null;
        ConfigRow candidate = new ConfigRow(name, settings, 0, null, stand, null, null);
        Map<String, ConfigRow> trial = new TreeMap<>(db.applied());
        trial.put(name, candidate);
        try {
            db.rowProperties().of(candidate, db.file());
            Config effective = db.file().with(db.rowProperties().properties(trial, db.file()));
            ServerMain.check(effective);
            if (db.reloadCheck() != null) {
                db.reloadCheck().accept(effective); // what only a restart changes is refused before it is stored
            }
        } catch (ConfigException | IllegalArgumentException e) {
            throw new Refused(422, List.of(problem(name, e.getMessage())));
        }
    }

    /**
     * A refusal's setting, as the row names it ({@code auth.port}), from the key the message starts with. A conflict
     * told from the other side ("virtual-server.harbour.accounting.port: … already taken by
     * virtual-server.alpha.accounting.port", when alpha is the one written) is turned around: the written virtual
     * server's setting, taken by the other's.
     */
    static Problem problem(String name, String message) {
        int colon = message.indexOf(": ");
        String key = colon < 0 ? "" : message.substring(0, colon);
        String own = "virtual-server." + name + ".";
        String takenBy = " already taken by " + own;
        int at = message.indexOf(takenBy);
        if (colon >= 0 && !key.startsWith(own) && at >= 0) {
            int end = at + takenBy.length();
            while (end < message.length()
                    && !Character.isWhitespace(message.charAt(end))
                    && message.charAt(end) != ';'
                    && message.charAt(end) != ',') {
                end++;
            }
            String mine = message.substring(at + " already taken by ".length(), end);
            String what = message.substring(colon + 2, at); // "UDP port 21813 is"
            return new Problem(mine.substring(own.length()), what + " already taken by " + key);
        }
        String entry = "nas." + ConfigRowProperties.catchAllEntry(name) + ".";
        if (key.startsWith(own)) {
            key = key.substring(own.length());
        } else if (key.startsWith(entry)) {
            key = ConfigRowProperties.CATCH_ALL + key.substring(entry.length());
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
        if (!db.applying()) {
            return w;
        }
        String why = db.refusedHere(name);
        return why == null ? w : w.refused(why);
    }
}

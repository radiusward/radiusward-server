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

    /** The virtual server row of {@code name} as the database has it now, or {@code null}. */
    private ConfigRow fresh(String name) throws SQLException {
        return fresh(ConfigRow.Kind.VIRTUAL_SERVER, name);
    }

    /** The row of {@code kind} and {@code name} as the database has it now, or {@code null}. */
    private ConfigRow fresh(ConfigRow.Kind kind, String name) throws SQLException {
        for (ConfigRow r : db.source().read()) {
            if (r.kind() == kind && r.name().equals(name)) {
                return r;
            }
        }
        return null;
    }

    /** Creates virtual server {@code name} (V6c); a catch-all gets a new secret, returned once. */
    Written create(String name, Map<String, String> settings, String by) throws Refused {
        return create(name, settings, Map.of(), by);
    }

    /** As above with its secret settings ({@code auth.store.db.password} → value), sealed apart (V6e). */
    Written create(String name, Map<String, String> settings, Map<String, String> secrets, String by) throws Refused {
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
            plainSecrets(settings);
            Map<String, byte[]> sealed = sealSettings(name, secrets);
            validate(name, settings, secret != null, base64(sealed));
            long version;
            try {
                version = store.create(name, settings, by, secret == null ? null : seal.seal(name, secret), sealed);
            } catch (SQLException e) {
                throw unavailable("written", e);
            }
            if (version < 0) {
                throw new Refused(409, "virtual server " + name + " exists already");
            }
            audit("created", name, version, by, settings.keySet(), secret != null);
            auditSecrets(name, sealed.keySet(), java.util.Set.of());
            db.applyNow();
            return applied(name, new Written(version, secret));
        }
    }

    /**
     * Replaces virtual server {@code name}'s settings if its version is still {@code expected} ({@code If-Match});
     * a catch-all added now gets a new secret, one taken away loses its secret.
     */
    Written replace(String name, Map<String, String> settings, long expected, String by) throws Refused {
        return replace(name, settings, Map.of(), expected, by);
    }

    /**
     * As above with its secret settings: {@code secrets} set (a {@code null} value removes that one), sealed apart;
     * the secrets not named are kept (V6e).
     */
    Written replace(String name, Map<String, String> settings, Map<String, String> secrets, long expected, String by)
            throws Refused {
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
            plainSecrets(settings);
            Map<String, String> set = new TreeMap<>();
            java.util.Set<String> drop = new java.util.TreeSet<>();
            secrets.forEach((k, v) -> {
                if (v == null) {
                    drop.add(k);
                } else {
                    set.put(k, v);
                }
            });
            for (String k : drop) {
                settingSecretKey(k);
            }
            Map<String, byte[]> put = sealSettings(name, set);
            Map<String, String> after = new TreeMap<>(current.secrets());
            after.putAll(base64(put));
            after.keySet().removeAll(drop);
            validate(name, settings, catchAll, after);
            long version;
            try {
                version = store.replace(
                        name,
                        settings,
                        expected,
                        by,
                        secret == null ? null : seal.seal(name, secret),
                        !catchAll && current.secret() != null,
                        put,
                        drop);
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
            auditSecrets(name, put.keySet(), drop);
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
                Config effective = db.effective(db.file(), without);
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

    /** Setting of a rotated API token's overlap end (ADR 0074, V4c amended); the previous token is a sealed secret. */
    static final String TOKEN_PREVIOUS_UNTIL = "api.token.previous.until";

    /**
     * A new API token for virtual server {@code name}, returned once; the one it replaces is accepted until
     * {@code overlap} has passed ({@code 0}: not at all), so the tools that use it can be moved over. Refused while a
     * previous one is still accepted: end that overlap first.
     */
    Written rotateToken(String name, Duration overlap, String by) throws Refused {
        synchronized (db) { // one change at a time, and none while the rows are applied
            if (overlap.isNegative() || overlap.compareTo(Duration.ofDays(30)) > 0) {
                throw new Refused(422, List.of(new Problem("overlap", "from 0s to 30d")));
            }
            ConfigRow current = storedRow(name);
            if (seal == null) {
                throw new Refused(
                        409,
                        "a virtual server's API token is sealed: needs config.secrets.key-file on the"
                                + " RADIUS servers");
            }
            String until = current.settings().get(TOKEN_PREVIOUS_UNTIL);
            if (until != null && current.secrets().containsKey("api.token.previous")) {
                Instant ends = Instant.parse(until);
                if (ends.isAfter(Instant.now())) {
                    throw new Refused(
                            409,
                            "virtual server " + name + ": its previous API token is accepted until "
                                    + ends
                                    + "; end that overlap first (api-token/end-overlap), so tools still on it are not"
                                    + " cut off");
                }
            }
            String old = current.secrets().containsKey("api.token")
                    ? seal.open(
                            ConfigRowProperties.virtualServerBinding(name, "api.token"),
                            java.util.Base64.getDecoder()
                                    .decode(current.secrets().get("api.token")))
                    : null;
            String token = SecretSeal.newSecret();
            Instant ends = Instant.now().plus(overlap).truncatedTo(java.time.temporal.ChronoUnit.SECONDS);
            boolean keepOld = old != null && !overlap.isZero();
            Map<String, String> settings = new TreeMap<>(current.settings());
            Map<String, String> secrets = new java.util.HashMap<>();
            secrets.put("api.token", token);
            if (keepOld) {
                settings.put(TOKEN_PREVIOUS_UNTIL, ends.toString());
                secrets.put("api.token.previous", old);
            } else {
                settings.remove(TOKEN_PREVIOUS_UNTIL);
                if (current.secrets().containsKey("api.token.previous")) {
                    secrets.put("api.token.previous", null);
                }
            }
            Written w = replace(name, settings, secrets, current.version(), by);
            LOG.info(
                    "virtual server {}: API token {} by {}{}",
                    name,
                    old == null ? "set" : "rotated",
                    by,
                    keepOld ? ", the previous one accepted for " + overlap : "");
            return new Written(w.version(), token, keepOld ? ends : null, w.refusal());
        }
    }

    /** Only the current API token of {@code name} from now on. */
    void endTokenOverlap(String name, String by) throws Refused {
        synchronized (db) { // one change at a time, and none while the rows are applied
            ConfigRow current = storedRow(name);
            if (!current.settings().containsKey(TOKEN_PREVIOUS_UNTIL)
                    && !current.secrets().containsKey("api.token.previous")) {
                return; // nothing to end
            }
            Map<String, String> settings = new TreeMap<>(current.settings());
            settings.remove(TOKEN_PREVIOUS_UNTIL);
            Map<String, String> secrets = new java.util.HashMap<>();
            if (current.secrets().containsKey("api.token.previous")) {
                secrets.put("api.token.previous", null);
            }
            replace(name, settings, secrets, current.version(), by);
            LOG.info("virtual server {}: the previous API token ended by {}", name, by);
        }
    }

    /** Virtual server {@code name} as stored now; refused for one of the file, or none. */
    private ConfigRow storedRow(String name) throws Refused {
        if (db.inFile(name)) {
            throw new Refused(
                    409,
                    "virtual server " + name + " is defined in the configuration file: its API token is"
                            + " set there (virtual-server." + name + ".api.token) and changes with a restart");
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
        return current;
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
    private void validate(String name, Map<String, String> settings, boolean catchAll, Map<String, String> secrets)
            throws Refused {
        if (catchAll && seal == null) {
            throw new Refused(
                    422,
                    List.of(new Problem(
                            ConfigRowProperties.CATCH_ALL + "address",
                            "needs config.secrets.key-file on the" + " RADIUS servers, which seals its secret")));
        }
        String stand = catchAll ? java.util.Base64.getEncoder().encodeToString(seal.seal(name, "stand-in")) : null;
        ConfigRow candidate = new ConfigRow(name, settings, 0, null, stand, null, null).withSecrets(secrets);
        Map<String, ConfigRow> trial = new TreeMap<>(db.applied());
        trial.put(name, candidate);
        try {
            db.rowProperties().of(candidate, db.file());
            Config effective = db.effective(db.file(), trial);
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

    /** A secret in a virtual server's settings, in clear, is refused: it goes in its secrets, sealed (V6e). */
    private static void plainSecrets(Map<String, String> settings) throws Refused {
        List<Problem> problems = new java.util.ArrayList<>();
        new TreeMap<>(settings).forEach((k, v) -> {
            if (ConfigRowProperties.virtualServerSecret(k) && !v.trim().startsWith("${")) {
                problems.add(new Problem(
                        k, "a secret: send it in secrets, which the RADIUS servers seal; never in" + " settings"));
            }
        });
        if (!problems.isEmpty()) {
            throw new Refused(422, problems);
        }
    }

    private static void settingSecretKey(String key) throws Refused {
        if (!ConfigRowProperties.virtualServerSecret(key)) {
            throw new Refused(
                    422,
                    List.of(new Problem(
                            "secrets." + key,
                            "not a secret setting: secrets are auth.*, proxy.* and"
                                    + " home.* passwords, secrets and tokens")));
        }
    }

    /** Virtual server {@code name}'s secret settings sealed, each bound to it and its key. */
    private Map<String, byte[]> sealSettings(String name, Map<String, String> plain) throws Refused {
        Map<String, byte[]> out = new TreeMap<>();
        for (Map.Entry<String, String> e : new TreeMap<>(plain).entrySet()) {
            settingSecretKey(e.getKey());
            if (e.getValue().isEmpty()) {
                throw new Refused(422, List.of(new Problem("secrets." + e.getKey(), "empty")));
            }
            if (seal == null) {
                throw new Refused(
                        422,
                        List.of(new Problem(
                                "secrets." + e.getKey(),
                                "needs config.secrets.key-file on" + " the RADIUS servers, which seals it")));
            }
            out.put(e.getKey(), seal.seal(ConfigRowProperties.virtualServerBinding(name, e.getKey()), e.getValue()));
        }
        return out;
    }

    private static Map<String, String> base64(Map<String, byte[]> sealed) {
        Map<String, String> out = new TreeMap<>();
        sealed.forEach((k, v) -> out.put(k, java.util.Base64.getEncoder().encodeToString(v)));
        return out;
    }

    private static void auditSecrets(String name, java.util.Set<String> set, java.util.Set<String> removed) {
        if (!set.isEmpty() || !removed.isEmpty()) { // their names only, never a value
            LOG.info(
                    "virtual server {}: secrets{}{}",
                    name,
                    set.isEmpty() ? "" : " set " + set,
                    removed.isEmpty() ? "" : " removed " + removed);
        }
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
        String why = refusedHere(name);
        return why == null ? w : w.refused(why);
    }

    /** Why this server does not run the row of {@code key} it applied just now; {@code null}: it does, or it only stores. */
    private String refusedHere(String key) {
        return db.applying() ? db.refusedHere(key) : null;
    }

    // ---- NAS entries (ADR 0075) ----------------------------------------------------------------------------------

    /** A NAS row written: its version and the secrets the server made now, by key (answered once). */
    record NasWritten(long version, Map<String, String> generated, String refusal) {
        NasWritten refused(String why) {
            return new NasWritten(version, generated, why);
        }

        @Override
        public String toString() {
            return "NasWritten[version " + version + ", generated " + generated.keySet() + "]"; // never a value
        }
    }

    /**
     * Creates NAS entry {@code name} (ADR 0075): {@code secrets} set as given, {@code generate} made here and answered
     * once.
     */
    /** A stored certificate's name (ADR 0076): letters, digits, {@code .}, {@code -} and {@code _}. */
    static final java.util.regex.Pattern CERTIFICATE_NAME =
            java.util.regex.Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,62}");

    /** What a stored certificate's key is sealed to: its name, so a sealed key copied to another row does not open. */
    static String certificateBinding(String name) {
        return "certificate/" + name;
    }

    /** A certificate written: its version and what was read. */
    record CertificateWritten(long version, CertificateCheck.Result check) {}

    /**
     * What a certificate of {@code kind} ({@code server}, {@code ca}) is and whether it may be stored, without storing
     * it ({@code POST /certificates/_check}).
     */
    static CertificateCheck.Result checkCertificate(String kind, String pem, String key) throws Refused {
        CertificateCheck.Kind k = CertificateCheck.Kind.of(kind);
        if (k == null) {
            throw new Refused(422, List.of(new Problem("kind", "server or ca")));
        }
        if (k == CertificateCheck.Kind.CA && key != null && !key.isBlank()) {
            throw new Refused(422, List.of(new Problem("key", "a CA is stored without a key")));
        }
        return k == CertificateCheck.Kind.SERVER
                ? CertificateCheck.server(pem, key, Instant.now())
                : CertificateCheck.ca(pem, Instant.now());
    }

    /** Stores certificate {@code name}, checked first; its key sealed. */
    CertificateWritten createCertificate(String name, String kind, String pem, String key, String by) throws Refused {
        synchronized (db) {
            if (name == null || !CERTIFICATE_NAME.matcher(name).matches()) {
                throw new Refused(
                        422,
                        List.of(new Problem(
                                "name",
                                "letters, digits, ., - and _, at most 63 characters, starting with a letter or"
                                        + " digit")));
            }
            CertificateCheck.Result check = checked(kind, pem, key);
            byte[] sealed = sealKey(name, check.kind(), key);
            long version;
            try {
                version = store().createCertificate(name, check.kind().text, pem, sealed, by);
            } catch (SQLException e) {
                throw unavailable("written", e);
            }
            if (version < 0) {
                throw new Refused(409, "certificate " + name + " exists already");
            }
            LOG.info(
                    "Certificate {} ({}) stored by {} (version {}): {}",
                    name,
                    kind,
                    by,
                    version,
                    check.first().subject());
            certificatesChanged();
            return new CertificateWritten(version, check);
        }
    }

    /**
     * Replaces certificate {@code name} (a renewal) if its version is still {@code expected}; of the kind it has
     * when {@code kind} is {@code null}.
     */
    CertificateWritten replaceCertificate(String name, String kind, String pem, String key, long expected, String by)
            throws Refused {
        synchronized (db) {
            ConfigStore store = store();
            ConfigStore.StoredCertificate current;
            try {
                current = store.certificates().stream()
                        .filter(c -> c.name().equals(name))
                        .findFirst()
                        .orElse(null);
            } catch (SQLException e) {
                throw unavailable("read", e);
            }
            if (current == null) {
                throw new Refused(404, "no such certificate");
            }
            String wanted = kind == null ? current.kind() : kind;
            if (!wanted.equals(current.kind())) {
                throw new Refused(
                        422,
                        List.of(new Problem(
                                "kind",
                                "certificate " + name + " is a " + current.kind() + " certificate; it stays one")));
            }
            CertificateCheck.Result check = checked(wanted, pem, key);
            byte[] sealed = sealKey(name, check.kind(), key);
            long version;
            try {
                version = store.replaceCertificate(name, wanted, pem, sealed, expected, by);
            } catch (SQLException e) {
                throw unavailable("written", e);
            }
            if (version == -1) {
                throw new Refused(
                        412, "certificate " + name + " was changed since version " + expected + "; read it again");
            }
            if (version == -2) {
                throw new Refused(404, "no such certificate");
            }
            LOG.info(
                    "Certificate {} replaced by {} (version {}): {}",
                    name,
                    by,
                    version,
                    check.first().subject());
            certificatesChanged();
            return new CertificateWritten(version, check);
        }
    }

    /** Deletes certificate {@code name} if its version is still {@code expected}. */
    void deleteCertificate(String name, long expected, String by) throws Refused {
        synchronized (db) {
            List<String> named = StoredCertificateFiles.namedBy(db.named(), name);
            if (!named.isEmpty()) {
                throw new Refused(
                        409,
                        "certificate " + name + " is in use: " + String.join(", ", named)
                                + " name it; change those first");
            }
            long deleted;
            try {
                deleted = store().deleteCertificate(name, expected);
            } catch (SQLException e) {
                throw unavailable("written", e);
            }
            if (deleted == -1) {
                throw new Refused(
                        412, "certificate " + name + " was changed since version " + expected + "; read it again");
            }
            if (deleted == -2) {
                throw new Refused(404, "no such certificate");
            }
            LOG.info("Certificate {} deleted by {}", name, by);
            certificatesChanged();
        }
    }

    /** The stored certificates' files brought up to date at once, and rows waiting for one tried again. */
    private void certificatesChanged() {
        try {
            if (db.refreshCertificates()) {
                db.applyNow();
            }
        } catch (SQLException e) {
            LOG.warn(
                    "Stored certificates written but not read back yet; the next check reads them: {}", e.getMessage());
        }
    }

    private static CertificateCheck.Result checked(String kind, String pem, String key) throws Refused {
        CertificateCheck.Result check = checkCertificate(kind, pem, key);
        if (check.refused()) {
            throw new Refused(422, check.refusals());
        }
        return check;
    }

    /** A server certificate's key sealed to its name; {@code null} for a CA. */
    private byte[] sealKey(String name, CertificateCheck.Kind kind, String key) throws Refused {
        if (kind == CertificateCheck.Kind.CA) {
            return null;
        }
        if (seal == null) {
            throw new Refused(
                    409, "storing a server certificate needs config.secrets.key-file: its key is sealed" + " with it");
        }
        return seal.seal(certificateBinding(name), key);
    }

    NasWritten createNas(
            String name,
            Map<String, String> settings,
            Map<String, String> secrets,
            java.util.Set<String> generate,
            String by)
            throws Refused {
        synchronized (db) { // one change at a time, and none while the rows are applied
            if (!ConfigRowProperties.NAS_NAME.matcher(name).matches()) {
                throw new Refused(
                        422,
                        List.of(new Problem(
                                "name",
                                "letters, digits, - and _, at most 63 characters,"
                                        + " starting with a letter or digit")));
            }
            nasNameFree(name);
            ConfigStore store = store();
            Map<String, String> made = made(secrets, generate);
            Map<String, String> plain = new TreeMap<>(secrets);
            plain.putAll(made);
            Map<String, byte[]> sealed = sealAll(name, plain);
            validateNas(name, settings, sealed);
            long version;
            try {
                version = store.createNas(name, settings, by, sealed);
            } catch (SQLException e) {
                throw unavailable("written", e);
            }
            if (version < 0) {
                throw new Refused(409, "NAS entry " + name + " exists already");
            }
            LOG.info(
                    "NAS entry {} created by {} (version {}): settings {}{}",
                    name,
                    by,
                    version,
                    settings.keySet(),
                    plain.isEmpty() ? "" : "; secrets " + plain.keySet());
            db.applyNow();
            return appliedNas(name, new NasWritten(version, made, null));
        }
    }

    /**
     * Replaces NAS entry {@code name}'s settings if its version is still {@code expected}: {@code secrets} set (a
     * {@code null} value removes that secret), {@code generate} made here; the secrets not named are kept.
     */
    NasWritten replaceNas(
            String name,
            Map<String, String> settings,
            Map<String, String> secrets,
            java.util.Set<String> generate,
            long expected,
            String by)
            throws Refused {
        synchronized (db) { // one change at a time, and none while the rows are applied
            if (db.nasInFile(name)) {
                throw new Refused(
                        409,
                        "NAS entry " + name + " is defined in the configuration file, which is"
                                + " read-only through the API");
            }
            ConfigStore store = store();
            ConfigRow current;
            try {
                current = fresh(ConfigRow.Kind.NAS, name);
            } catch (SQLException e) {
                throw unavailable("read", e);
            }
            if (current == null) {
                throw new Refused(404, "no such NAS entry");
            }
            if (current.version() != expected) {
                throw new Refused(
                        412,
                        "NAS entry " + name + " is at version " + current.version() + ", not " + expected
                                + ": someone changed it; read it again");
            }
            Map<String, String> set = new TreeMap<>();
            java.util.Set<String> drop = new java.util.TreeSet<>();
            secrets.forEach((k, v) -> {
                if (v == null) {
                    drop.add(k);
                } else {
                    set.put(k, v);
                }
            });
            Map<String, String> made = made(set, generate);
            set.putAll(made);
            for (String k : drop) {
                secretKey(k);
            }
            Map<String, byte[]> put = sealAll(name, set);
            Map<String, byte[]> after = new TreeMap<>();
            current.secrets()
                    .forEach(
                            (k, v) -> after.put(k, java.util.Base64.getDecoder().decode(v)));
            after.putAll(put);
            after.keySet().removeAll(drop);
            validateNas(name, settings, after);
            long version;
            try {
                version = store.replaceNas(name, settings, expected, by, put, drop);
            } catch (SQLException e) {
                throw unavailable("written", e);
            }
            if (version == -1) {
                throw new Refused(412, "NAS entry " + name + " was changed meanwhile; read it again");
            }
            if (version == -2) {
                throw new Refused(404, "no such NAS entry");
            }
            java.util.Set<String> changed = new TreeSet<>(settings.keySet());
            changed.addAll(current.settings().keySet());
            changed.removeIf(
                    k -> Objects.equals(settings.get(k), current.settings().get(k)));
            LOG.info(
                    "NAS entry {} changed by {} (version {}): {}{}{}",
                    name,
                    by,
                    version,
                    changed.isEmpty() ? "no settings changed" : "settings " + String.join(", ", changed),
                    put.isEmpty() ? "" : "; secrets set " + put.keySet(),
                    drop.isEmpty() ? "" : "; secrets removed " + drop);
            db.applyNow();
            return appliedNas(name, new NasWritten(version, made, null));
        }
    }

    /** Deletes NAS entry {@code name} and its secrets. */
    void deleteNas(String name, long expected, String by) throws Refused {
        synchronized (db) { // one change at a time, and none while the rows are applied
            if (db.nasInFile(name)) {
                throw new Refused(409, "NAS entry " + name + " is defined in the configuration file");
            }
            try {
                long deleted = store().deleteNas(name, expected);
                if (deleted == -1) {
                    throw new Refused(
                            412, "NAS entry " + name + " was changed since version " + expected + "; read it again");
                }
                if (deleted == -2) {
                    throw new Refused(404, "no such NAS entry");
                }
            } catch (SQLException e) {
                throw unavailable("written", e);
            }
            LOG.info("NAS entry {} deleted by {}", name, by);
            db.applyNow();
        }
    }

    /** A name the file or a virtual server's catch-all does not take. */
    private void nasNameFree(String name) throws Refused {
        if (db.nasInFile(name)) {
            throw new Refused(409, "NAS entry " + name + " is defined in the configuration file");
        }
        for (ConfigRow r : db.applied().values()) {
            if (!r.isNas()
                    && ConfigRowProperties.catchAllEntry(r.name()).equals(name)
                    && r.settings().keySet().stream().anyMatch(k -> k.startsWith(ConfigRowProperties.CATCH_ALL))) {
                throw new Refused(409, "NAS entry " + name + " is virtual server " + r.name() + "'s catch-all");
            }
        }
    }

    /** The secrets to generate, made now; refused when a key is unknown or also given a value. */
    private Map<String, String> made(Map<String, String> secrets, java.util.Set<String> generate) throws Refused {
        Map<String, String> out = new TreeMap<>();
        for (String k : new java.util.TreeSet<>(generate)) {
            secretKey(k);
            if (secrets.containsKey(k)) {
                throw new Refused(422, List.of(new Problem("secrets." + k, "given and to be generated; one of them")));
            }
            out.put(k, SecretSeal.newSecret());
        }
        return out;
    }

    private static void secretKey(String k) throws Refused {
        if (!ConfigRowProperties.NAS_SECRETS.contains(k)) {
            throw new Refused(
                    422,
                    List.of(new Problem(
                            "secrets." + k,
                            "not a secret a NAS entry has; one of " + ConfigRowProperties.NAS_SECRETS)));
        }
    }

    /** Each secret sealed to its entry and key; refused when one is empty or there is no key file. */
    private Map<String, byte[]> sealAll(String name, Map<String, String> plain) throws Refused {
        Map<String, byte[]> out = new TreeMap<>();
        for (Map.Entry<String, String> e : plain.entrySet()) {
            secretKey(e.getKey());
            if (e.getValue().isEmpty()) {
                throw new Refused(422, List.of(new Problem("secrets." + e.getKey(), "empty")));
            }
            if (seal == null) {
                throw new Refused(
                        422,
                        List.of(new Problem(
                                "secrets." + e.getKey(),
                                "needs config.secrets.key-file on" + " the RADIUS servers, which seals it")));
            }
            out.put(e.getKey(), seal.seal(ConfigRowProperties.nasBinding(name, e.getKey()), e.getValue()));
        }
        return out;
    }

    /** Checks a NAS row as a start would, with the file and the rows in use; refusals named by their setting. */
    private void validateNas(String name, Map<String, String> settings, Map<String, byte[]> sealed) throws Refused {
        Map<String, String> encoded = new TreeMap<>();
        sealed.forEach((k, v) -> encoded.put(k, java.util.Base64.getEncoder().encodeToString(v)));
        ConfigRow candidate = ConfigRow.nas(name, settings, 0, null, encoded);
        Map<String, ConfigRow> trial = new TreeMap<>(db.applied());
        trial.put(candidate.key(), candidate);
        try {
            db.rowProperties().of(candidate, db.file());
            Config effective = db.effective(db.file(), trial);
            ServerMain.check(effective);
            if (db.reloadCheck() != null) {
                db.reloadCheck().accept(effective); // what only a restart changes is refused before it is stored
            }
        } catch (ConfigException | IllegalArgumentException e) {
            throw new Refused(422, List.of(nasProblem(name, e.getMessage())));
        }
    }

    /** A refusal's field as the NAS row names it: a setting's key, or {@code secrets.<key>} for a secret. */
    static Problem nasProblem(String name, String message) {
        int colon = message.indexOf(": ");
        String key = colon < 0 ? "" : message.substring(0, colon);
        String own = "nas." + name + ".";
        if (key.startsWith(own)) {
            key = key.substring(own.length());
            if (ConfigRowProperties.NAS_SECRETS.contains(key)) {
                key = "secrets." + key;
            }
        } else if (key.equals("nas." + name)) {
            key = "name";
        }
        return new Problem(key, colon < 0 ? message : message.substring(colon + 2));
    }

    /** {@code w}, saying why this server refused to apply it if it did: stored, but not in use. */
    private NasWritten appliedNas(String name, NasWritten w) {
        String why = refusedHere(ConfigRow.NAS_KEY + name);
        return why == null ? w : w.refused(why);
    }
}

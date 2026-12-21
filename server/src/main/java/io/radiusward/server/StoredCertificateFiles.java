/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The certificates of the configuration database as files this RADIUS server loads (ADR 0076, C2): each stored
 * certificate written to a directory only the server's user reads, a server certificate's key opened from its seal, and
 * {@code db:<name>} in a TLS setting resolved to those files. Everything that loads TLS material then works as for files
 * the operator places, a renewal included: the files change, the server reads them again at its next {@code reload}.
 */
final class StoredCertificateFiles {

    private static final Logger LOG = LogManager.getLogger(StoredCertificateFiles.class);

    /** How a setting names a stored certificate: {@code radsec.certificate = db:lounge}. */
    static final String PREFIX = "db:";

    /** The settings families whose {@code certificate} and {@code ca} may name a stored certificate. */
    static final List<String> FAMILIES = List.of("auth.eap.tls.", "radsec.", "tacacs.tls.");

    private final Path dir;
    private final SecretSeal seal;

    /** What is written, by name: its version; a key that did not open is not written and noted in {@link #unusable}. */
    private Map<String, ConfigStore.StoredCertificate> written = Map.of();

    private Map<String, String> unusable = Map.of();

    StoredCertificateFiles(Path dir, SecretSeal seal) {
        this.dir = dir;
        this.seal = seal;
    }

    /** The directory of {@code config.sql.certificates.dir}, by default one of this server's below the temp dir. */
    static StoredCertificateFiles from(Config config, SecretSeal seal) {
        String dir = config.string("config.sql.certificates.dir", "").trim();
        return new StoredCertificateFiles(
                dir.isEmpty()
                        ? Path.of(
                                System.getProperty("java.io.tmpdir"),
                                "radiusward-certificates-"
                                        + config.string("server.id", "0").trim())
                        : Path.of(dir),
                seal);
    }

    /**
     * The files made to match {@code all}: new and changed ones written (atomically: a reader sees the old file or
     * the new one), removed ones deleted.
     *
     * @return whether anything changed
     */
    synchronized boolean update(List<ConfigStore.StoredCertificate> all) {
        Map<String, ConfigStore.StoredCertificate> next = new TreeMap<>();
        all.forEach(c -> next.put(c.name(), c));
        Map<String, String> notUsable = new TreeMap<>(unusable);
        notUsable.keySet().retainAll(next.keySet());
        boolean changed = false;
        try {
            directory();
            for (ConfigStore.StoredCertificate c : next.values()) {
                ConfigStore.StoredCertificate before = written.get(c.name());
                if (before != null && before.version() == c.version()) {
                    continue;
                }
                changed = true;
                notUsable.remove(c.name());
                String key = null;
                if (c.key() != null) {
                    try {
                        key = seal == null ? null : seal.open(ConfigWrites.certificateBinding(c.name()), c.key());
                    } catch (IllegalArgumentException e) {
                        key = null;
                    }
                    if (key == null) {
                        notUsable.put(c.name(), "its key does not open with config.secrets.key-file");
                        LOG.warn("Stored certificate {}: its key does not open with config.secrets.key-file", c.name());
                        continue;
                    }
                }
                write(chain(c.name()), c.pem());
                if (key != null) {
                    write(key(c.name()), key);
                }
            }
            for (String gone : written.keySet()) {
                if (!next.containsKey(gone)) {
                    changed = true;
                    Files.deleteIfExists(chain(gone));
                    Files.deleteIfExists(key(gone));
                }
            }
        } catch (IOException e) {
            throw new ConfigException(
                    "config.sql.certificates.dir: cannot write the stored certificates to " + dir + ": "
                            + e.getMessage(),
                    e);
        }
        written = Map.copyOf(next);
        unusable = Map.copyOf(notUsable);
        return changed;
    }

    /**
     * {@code config} with every {@code db:<name>} of a TLS setting replaced by the file of that stored certificate: a
     * server certificate's {@code certificate} by its chain, with {@code key} set to its key file; a {@code ca} by the
     * CA's certificates. A name not stored, of the other kind, or whose key does not open refuses the setting.
     */
    synchronized Config resolve(Config config) {
        Map<String, String> resolved = new TreeMap<>();
        for (String prefix : prefixes(config)) {
            for (String family : families(config, prefix)) {
                String certificate = prefix + family + "certificate";
                String name = named(config, certificate);
                if (name != null) {
                    stored(certificate, name, "server");
                    if (config.has(prefix + family + "key")) {
                        throw new ConfigException(prefix + family + "key: not with " + certificate + " = " + PREFIX
                                + name + ", whose key is stored with it");
                    }
                    resolved.put(certificate, chain(name).toString());
                    resolved.put(prefix + family + "key", key(name).toString());
                }
                String ca = prefix + family + "ca";
                name = named(config, ca);
                if (name != null) {
                    stored(ca, name, "ca");
                    resolved.put(ca, chain(name).toString());
                }
            }
        }
        return resolved.isEmpty() ? config : config.with(resolved);
    }

    /**
     * Which settings of {@code config} name stored certificate {@code name}: {@code default}'s keys as they are, a
     * virtual server's below {@code virtual-server.<name>.}.
     */
    static List<String> namedBy(Config config, String name) {
        List<String> out = new ArrayList<>();
        for (String prefix : prefixes(config)) {
            for (String family : families(config, prefix)) {
                for (String last : List.of("certificate", "ca")) {
                    if (name.equals(named(config, prefix + family + last))) {
                        out.add(prefix + family + last);
                    }
                }
            }
        }
        return out;
    }

    /**
     * Refuses a {@code db:<name>} left in {@code config}: one the configuration database did not resolve, as without
     * {@code config.sql.url}.
     */
    static void noneLeft(Config config) {
        for (String prefix : prefixes(config)) {
            for (String family : families(config, prefix)) {
                for (String last : List.of("certificate", "ca")) {
                    String name = named(config, prefix + family + last);
                    if (name != null) {
                        throw new ConfigException(prefix + family + last + ": " + PREFIX + name + " names a stored"
                                + " certificate, which needs a configuration database (config.sql.url)");
                    }
                }
            }
        }
    }

    /** {@code default}'s keys and every virtual server's. */
    /**
     * The TLS settings below {@code prefix} that may name a stored certificate: EAP, RadSec and DTLS, TACACS+ over TLS,
     * and each home server's client certificate and CA ({@code home.<id>.tls.}, ADR 0078: a virtual server's realms
     * and home servers kept in the configuration database).
     */
    private static List<String> families(Config config, String prefix) {
        List<String> out = new ArrayList<>(FAMILIES);
        for (String home : config.names(prefix + "home")) {
            out.add("home." + home + ".tls.");
        }
        return out;
    }

    private static List<String> prefixes(Config config) {
        List<String> out = new ArrayList<>();
        out.add("");
        for (String v : config.names("virtual-server")) {
            out.add("virtual-server." + v + ".");
        }
        return out;
    }

    /** The stored certificate {@code key} names; {@code null} when it names none. */
    static String named(Config config, String key) {
        String value = config.raw(key);
        return value != null && value.trim().startsWith(PREFIX)
                ? value.trim().substring(PREFIX.length()).trim()
                : null;
    }

    private void stored(String setting, String name, String kind) {
        ConfigStore.StoredCertificate c = written.get(name);
        if (c == null) {
            throw new ConfigException(setting + ": no stored certificate " + name + " (/certificates)");
        }
        if (!c.kind().equals(kind)) {
            throw new ConfigException(setting + ": " + name
                    + (c.kind().equals("ca")
                            ? " is a CA; a server certificate is needed here"
                            : " is a server certificate; a CA is needed here"));
        }
        String why = unusable.get(name);
        if (why != null) {
            throw new ConfigException(setting + ": stored certificate " + name + " cannot be used: " + why);
        }
    }

    /** The stored certificate {@code file} is the chain or the CA of, {@code null} for a file of the operator's. */
    synchronized String storedName(Path file) {
        if (file == null || !dir.equals(file.getParent())) {
            return null;
        }
        String name = file.getFileName().toString();
        if (!name.endsWith(".pem")) {
            return null;
        }
        name = name.substring(0, name.length() - ".pem".length());
        return written.containsKey(name) ? name : null;
    }

    Path chain(String name) {
        return dir.resolve(name + ".pem");
    }

    Path key(String name) {
        return dir.resolve(name + ".key");
    }

    private void directory() throws IOException {
        if (!Files.isDirectory(dir)) {
            Files.createDirectories(dir);
        }
        try {
            Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------"));
        } catch (UnsupportedOperationException e) {
            // not a POSIX file system: its own permissions apply
        }
    }

    private void write(Path file, String text) throws IOException {
        Path temp = Files.createTempFile(dir, ".writing-", ".tmp");
        try {
            try {
                Files.setPosixFilePermissions(temp, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException e) {
                // not a POSIX file system
            }
            Files.writeString(temp, text, StandardCharsets.US_ASCII);
            try {
                Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }
}

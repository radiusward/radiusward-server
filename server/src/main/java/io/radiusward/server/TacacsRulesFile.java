/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.function.LongSupplier;
import java.util.function.Predicate;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The TACACS+ rules file ({@code tacacs.rules}), checked for changes at most every {@code tacacs.rules.reload.interval}
 * by the worker that asks, and read again with the rest of the configuration on {@code SIGHUP} or {@code POST /reload}
 * (ADR 0054): a change that parses is used from the next request on, one that does not keeps the rules in use (and is
 * logged, or fails the reload). A file that does not parse at start stops the RADIUS server.
 */
final class TacacsRulesFile {

    private static final Logger LOG = LogManager.getLogger(TacacsRulesFile.class);

    private final Path path;
    private final long intervalMillis;
    private final Predicate<String> knownDevice;
    private final LongSupplier clockMillis;
    private volatile TacacsRules rules;
    private volatile long modified;
    private volatile long nextCheck;

    /** The file as read and parsed: its rules, the SHA-256 of its bytes, and its text. */
    private record Loaded(TacacsRules rules, String sha256, String text) {}

    /** The text of the rules in use: what a download gives, not the file as it may be now. */
    private volatile String text;

    /**
     * What this server runs, for the other servers and the console to compare: the file, its rule count and SHA-256,
     * when it was loaded; and the last change that was refused (the rules in use kept), until one loads again.
     *
     * @param loadedAtMillis wall-clock time the rules in use were loaded
     * @param refused why the last change was refused; {@code null} when the file in use is the newest
     * @param refusedAtMillis when it was refused; 0 without
     */
    record Status(String path, int rules, String sha256, long loadedAtMillis, String refused, long refusedAtMillis) {}

    private volatile Status status;

    /** Read by {@link #read}, not yet used: its SHA-256 goes with it into {@link #use}. */
    private Loaded pending;

    TacacsRulesFile(Path path, Duration interval, Predicate<String> knownDevice, LongSupplier clockMillis) {
        this.path = path;
        this.intervalMillis = interval.toMillis();
        this.knownDevice = knownDevice;
        this.clockMillis = clockMillis;
        this.modified = modified();
        Loaded first = load(knownDevice);
        this.rules = first.rules();
        this.text = first.text();
        this.status = new Status(path.toString(), rules.size(), first.sha256(), clockMillis.getAsLong(), null, 0);
        this.nextCheck = clockMillis.getAsLong() + intervalMillis;
        LOG.info("TACACS+ rules: {} from {}", rules.size(), path);
    }

    /** What this server runs now, and the last change refused. */
    Status status() {
        return status;
    }

    private Loaded load(Predicate<String> known) {
        byte[] bytes;
        try {
            bytes = Files.readAllBytes(path);
        } catch (IOException e) {
            throw new io.radiusward.common.config.ConfigException(
                    "tacacs.rules: cannot read " + path + ": " + e.getMessage());
        }
        String content = new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
        return new Loaded(TacacsRules.parse(content, path.toString(), known), sha256(bytes), content);
    }

    static String sha256(byte[] bytes) {
        try {
            return java.util.HexFormat.of()
                    .formatHex(
                            java.security.MessageDigest.getInstance("SHA-256").digest(bytes));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e); // every JDK has it
        }
    }

    /** The text of the rules in use (ADR 0081): a change that was refused is not in it. */
    String text() {
        return text;
    }

    private void loaded(Loaded l) {
        rules = l.rules();
        text = l.text();
        status = new Status(path.toString(), l.rules().size(), l.sha256(), clockMillis.getAsLong(), null, 0);
    }

    private void refused(String why) {
        Status s = status;
        status = new Status(s.path(), s.rules(), s.sha256(), s.loadedAtMillis(), why, clockMillis.getAsLong());
    }

    /** The rules in use, read again first if the file changed. */
    TacacsRules current() {
        long now = clockMillis.getAsLong();
        if (intervalMillis > 0 && now >= nextCheck) {
            reloadIfChanged(now);
        }
        return rules;
    }

    private synchronized void reloadIfChanged(long now) {
        if (now < nextCheck) {
            return; // another worker just checked
        }
        nextCheck = now + intervalMillis;
        long seen = modified();
        if (seen == modified) {
            return;
        }
        modified = seen;
        try {
            loaded(load(knownDevice));
            reloads.incrementAndGet();
            LOG.info("TACACS+ rules reloaded: {} from {}", rules.size(), path);
        } catch (RuntimeException e) {
            reloadFailures.incrementAndGet();
            refused(e.getMessage());
            LOG.warn("TACACS+ rules not reloaded, the previous ones stay: {}", e.getMessage());
        }
    }

    private final java.util.concurrent.atomic.AtomicLong reloads = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong reloadFailures = new java.util.concurrent.atomic.AtomicLong();

    /** Changes of the file seen by its check: loaded, and refused (the previous rules kept). */
    void writeMetrics(io.radiusward.common.management.PrometheusWriter w, String radiusServer) {
        w.counter(
                "radiusward_server_tacacs_rules_reloads_total",
                "Changes of the TACACS+ rules file (tacacs.rules): loaded, or refused and the previous rules kept");
        w.sample(reloads.get(), "server", radiusServer, "result", "loaded");
        w.sample(reloadFailures.get(), "server", radiusServer, "result", "failed");
    }

    /**
     * Reads the file now, for a reload of the configuration: the rules it holds, not yet used.
     *
     * @param knownDevice the NAS entries of the configuration being loaded
     * @throws io.radiusward.common.config.ConfigException if it does not parse
     */
    synchronized TacacsRules read(Predicate<String> knownDevice) {
        try {
            pending = load(knownDevice);
            return pending.rules();
        } catch (RuntimeException e) {
            refused(e.getMessage()); // the reload fails; the rules in use stay
            throw e;
        }
    }

    /** Uses rules read by {@link #read}; a change to the file after it is read again as usual. */
    synchronized void use(TacacsRules next) {
        Loaded read = pending;
        pending = null;
        if (read != null && read.rules() == next) {
            loaded(read);
        } else {
            rules = next;
        }
        modified = modified();
        LOG.info("TACACS+ rules reloaded: {} from {}", next.size(), path);
    }

    private long modified() {
        try {
            return Files.getLastModifiedTime(path).toMillis();
        } catch (IOException e) {
            return -1;
        }
    }
}

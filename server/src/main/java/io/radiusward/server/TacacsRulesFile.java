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

    TacacsRulesFile(Path path, Duration interval, Predicate<String> knownDevice, LongSupplier clockMillis) {
        this.path = path;
        this.intervalMillis = interval.toMillis();
        this.knownDevice = knownDevice;
        this.clockMillis = clockMillis;
        this.modified = modified();
        this.rules = TacacsRules.read(path, knownDevice);
        this.nextCheck = clockMillis.getAsLong() + intervalMillis;
        LOG.info("TACACS+ rules: {} from {}", rules.size(), path);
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
            rules = TacacsRules.read(path, knownDevice);
            reloads.incrementAndGet();
            LOG.info("TACACS+ rules reloaded: {} from {}", rules.size(), path);
        } catch (RuntimeException e) {
            reloadFailures.incrementAndGet();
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
    TacacsRules read(Predicate<String> knownDevice) {
        return TacacsRules.read(path, knownDevice);
    }

    /** Uses rules read by {@link #read}; a change to the file after it is read again as usual. */
    synchronized void use(TacacsRules next) {
        rules = next;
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

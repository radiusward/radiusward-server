/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * TACACS+ (RFC 8907, ADR 0070): {@code tacacs.*} for the listeners and {@code nas.<name>.tacacs*} for the devices that
 * may use it. Over TLS 1.3 (RFC 9887) for a device with {@code nas.<name>.tacacs = true}, its client certificate
 * required; plain TACACS+, obfuscated with a shared key, only for a device with {@code nas.<name>.tacacs.key} (D3).
 *
 * @param enabled {@code tacacs.enabled}
 * @param host the listen address ({@code server.listen.host})
 * @param tlsPort {@code tacacs.tls.port}, 300 (0 = any free port, for tests); -1 when no device uses TLS
 * @param plainPort {@code tacacs.plain.port}, 49 (0 = any free port); -1 when no device has a key
 * @param credentials the server's certificate and key, the CAs of client certificates, revocation, reload; {@code null}
 *     without TLS
 * @param connections connections held at once ({@code tacacs.connections}); more are closed right after accepting
 * @param connectionsPerDevice connections one device may hold at once ({@code tacacs.connections.per.device})
 * @param maxBody the longest packet body accepted ({@code tacacs.max.body}); a longer one closes the connection
 * @param singleConnect whether a device may carry several sessions on one connection ({@code tacacs.single.connect},
 *     RFC 8907 §4.3); without it the server closes each connection after its session
 * @param handshakeTimeout a TLS connection that has not completed its handshake by then is closed
 * @param handshakeThreads threads running the TLS handshake tasks, certificate checks and OCSP, off the agent's thread
 * @param idleTimeout a connection without traffic for this long is closed ({@code tacacs.idle.timeout}); zero = never
 * @param sessionsPerConnection authentication sessions one connection may have open at once
 *     ({@code tacacs.sessions.per.connection}); a START beyond is answered with ERROR
 * @param sessionTimeout an interactive login whose user has not typed the name or password asked for by then ends
 *     ({@code tacacs.session.timeout})
 * @param authTimeout a login or authorization request the workers have not decided by then is answered with ERROR
 *     ({@code tacacs.auth.timeout})
 * @param authorization command authorization: the rules file and its workers
 * @param accountingPending accounting records waiting for the cluster's commit at once
 *     ({@code tacacs.accounting.pending}); beyond, ERROR
 * @param devices the NAS entries that may use TACACS+, by name
 */
public record TacacsConfig(
        boolean enabled,
        String host,
        int tlsPort,
        int plainPort,
        TlsCredentials credentials,
        int connections,
        int connectionsPerDevice,
        int maxBody,
        boolean singleConnect,
        Duration handshakeTimeout,
        int handshakeThreads,
        Duration idleTimeout,
        int sessionsPerConnection,
        Duration sessionTimeout,
        Duration authTimeout,
        Authorization authorization,
        int accountingPending,
        Map<String, Device> devices) {

    /** TLS 1.3 only (RFC 9887 §3.1): TACACS+ over TLS has no older peers to serve. */
    static final List<String> VERSIONS = List.of("TLSv1.3");

    public static final TacacsConfig DISABLED = new TacacsConfig(
            false,
            "0.0.0.0",
            -1,
            -1,
            null,
            0,
            0,
            0,
            false,
            Duration.ZERO,
            1,
            Duration.ZERO,
            1,
            Duration.ZERO,
            Duration.ZERO,
            Authorization.NONE,
            0,
            Map.of());

    /**
     * Command authorization (RFC 8907 §6): decided by {@link TacacsRules} on workers of its own, since a user's groups
     * may come from a directory that takes its time.
     *
     * @param rules the rules file ({@code tacacs.rules}); {@code null}: authorization requests are answered with ERROR,
     *     so a device goes on to its next method
     * @param reload how often the file is checked for changes ({@code tacacs.rules.reload.interval}); a change that does
     *     not parse keeps the rules in use; zero: never
     * @param workers threads deciding requests ({@code tacacs.authorization.workers})
     * @param pending requests waiting for or with the workers at once ({@code tacacs.authorization.pending}); beyond,
     *     ERROR
     */
    public record Authorization(java.nio.file.Path rules, Duration reload, int workers, int pending) {

        public static final Authorization NONE = new Authorization(null, Duration.ZERO, 0, 0);

        static Authorization from(Config config) {
            String rules = config.string("tacacs.rules", "").trim();
            if (rules.isEmpty()) {
                return NONE;
            }
            return new Authorization(
                    java.nio.file.Path.of(rules),
                    config.duration("tacacs.rules.reload.interval", Duration.ofSeconds(5)),
                    config.integer("tacacs.authorization.workers", 2, 1, 64),
                    config.integer("tacacs.authorization.pending", 64, 1, 4096));
        }

        public boolean enabled() {
            return rules != null;
        }
    }

    /**
     * A device's TACACS+ settings.
     *
     * @param tls {@code nas.<name>.tacacs = true}: may connect over TLS
     * @param identity a name its client certificate must carry ({@code nas.<name>.tacacs.identity}); {@code null}: any
     *     certificate of {@code tacacs.tls.ca}
     * @param key the shared key of plain TACACS+ ({@code nas.<name>.tacacs.key}); {@code null}: TLS only
     */
    public record Device(boolean tls, String identity, byte[] key) {

        @Override
        public boolean equals(Object o) {
            return o instanceof Device d
                    && tls == d.tls
                    && java.util.Objects.equals(identity, d.identity)
                    && java.util.Arrays.equals(key, d.key);
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(tls, identity, java.util.Arrays.hashCode(key));
        }

        /** Never the key itself. */
        @Override
        public String toString() {
            return "Device[tls=" + tls + ", identity=" + identity + ", key=" + (key == null ? "none" : "set") + "]";
        }
    }

    public static TacacsConfig from(Config config, String listenHost) {
        if (!config.bool("tacacs.enabled", false)) {
            return DISABLED;
        }
        Map<String, Device> devices = devices(config); // may be none yet: TransportWarnings says so at start
        boolean haveDefaults = !config.string("tacacs.tls.ca", "").isBlank();
        // default's own listeners open for default's devices (ADR 0074; a virtual server's use its own ports), or when
        // their port is set: then devices added later, by a reload or the configuration database, find it open; over
        // TLS only with default's certificate configured (a set port without it waits for a TLS device, as before)
        boolean defaultTls = config.has("tacacs.tls.port") && haveDefaults
                || devices.entrySet().stream().anyMatch(e -> e.getValue().tls() && ofDefault(config, e.getKey()));
        boolean plain = config.has("tacacs.plain.port")
                || devices.entrySet().stream()
                        .anyMatch(e -> e.getValue().key() != null && ofDefault(config, e.getKey()));
        // the certificate: for any device over TLS, default's TLS port, or a virtual server's TLS port without its own
        boolean tls = defaultTls
                || devices.values().stream().anyMatch(Device::tls)
                || VirtualServers.names(config).stream()
                        .anyMatch(v -> config.has("virtual-server." + v + ".tacacs.tls.port")
                                && !config.has("virtual-server." + v + ".tacacs.tls.certificate"));
        // default's certificate is needed for default's TLS port and devices, and those of a virtual server without
        // its own
        boolean needsDefaults =
                devices.entrySet().stream().anyMatch(e -> e.getValue().tls() && !ownCertificate(config, e.getKey()));
        if (needsDefaults && !haveDefaults) {
            throw new ConfigException("tacacs.tls.ca: required, devices over TLS authenticate with certificates"
                    + " (RFC 9887); a virtual server with a certificate of its own (virtual-server.<name>.tacacs.tls.*)"
                    + " needs none of default's");
        }
        return new TacacsConfig(
                true,
                listenHost,
                defaultTls ? config.port("tacacs.tls.port", 300) : -1,
                plain ? config.port("tacacs.plain.port", 49) : -1,
                tls && haveDefaults ? credentials(config) : null,
                config.integer("tacacs.connections", 256, 1, TacacsLink.MAX_CONNECTIONS),
                config.atLeast("tacacs.connections.per.device", 16, 1),
                maxBody(config),
                config.bool("tacacs.single.connect", true),
                config.positive("tacacs.handshake.timeout", Duration.ofSeconds(10)),
                config.atLeast("tacacs.handshake.threads", 2, 1),
                config.duration("tacacs.idle.timeout", Duration.ofMinutes(10)),
                config.integer("tacacs.sessions.per.connection", 8, 1, 255),
                config.positive("tacacs.session.timeout", Duration.ofMinutes(2)),
                config.positive("tacacs.auth.timeout", Duration.ofSeconds(10)),
                Authorization.from(config),
                config.integer("tacacs.accounting.pending", 256, 1, 65_536),
                devices);
    }

    /** The devices' names in the order of their indexes, the same for the agent and the {@link TacacsLink}. */
    java.util.List<String> deviceNames() {
        return devices.keySet().stream().sorted().toList();
    }

    /** {@code tacacs.max.body}: 64k by default, from 1k (a body of every kind fits) to 16m. */
    private static int maxBody(Config config) {
        long bytes = config.bytes("tacacs.max.body", 64L << 10);
        if (bytes < 1024 || bytes > 16L << 20) {
            throw new ConfigException("tacacs.max.body: between 1k and 16m, got " + config.string("tacacs.max.body"));
        }
        return (int) bytes;
    }

    /** The NAS entries with {@code nas.<name>.tacacs = true} or a {@code nas.<name>.tacacs.key}. */
    /** Whether device {@code name}'s virtual server has a TACACS+ certificate of its own (ADR 0074). */
    static boolean ownCertificate(Config config, String name) {
        String vs = config.string("nas." + name + ".virtual-server", VirtualServers.DEFAULT)
                .trim();
        return !vs.equals(VirtualServers.DEFAULT)
                && config.has("virtual-server." + vs + "." + VirtualServers.TACACS_TLS + "certificate");
    }

    /** Whether NAS entry {@code name} is {@code default}'s. */
    static boolean ofDefault(Config config, String name) {
        return config.string("nas." + name + ".virtual-server", VirtualServers.DEFAULT)
                .trim()
                .equals(VirtualServers.DEFAULT);
    }

    static Map<String, Device> devices(Config config) {
        Map<String, Device> devices = new TreeMap<>();
        for (String name : config.names("nas")) {
            String prefix = "nas." + name + ".tacacs";
            boolean tls = config.bool(prefix, false);
            String key = config.string(prefix + ".key", "");
            if (!tls && key.isEmpty()) {
                continue;
            }
            String identity = config.string(prefix + ".identity", "").trim();
            if (!tls && !identity.isEmpty()) {
                throw new ConfigException(prefix + ".identity: names a TLS client certificate; set " + prefix
                        + " = true for the device to connect over TLS");
            }
            devices.put(
                    name,
                    new Device(
                            tls,
                            identity.isEmpty() ? null : identity,
                            key.isEmpty() ? null : key.getBytes(StandardCharsets.UTF_8)));
        }
        return Map.copyOf(devices);
    }

    /** The server's certificate and key and the CAs of client certificates, read from their files now. */
    private static TlsCredentials credentials(Config config) {
        return TlsCredentials.from(
                config,
                "tacacs.tls.",
                Path.of(config.string("tacacs.tls.certificate")),
                Path.of(config.string("tacacs.tls.key")),
                config.string("tacacs.tls.ca"),
                config.duration("tacacs.tls.session.timeout", Duration.ofHours(1)));
    }
}

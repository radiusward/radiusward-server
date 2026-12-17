/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * The TLS credentials of virtual servers with a certificate of their own (ADR 0074): built at start from their own
 * settings only ({@code virtual-server.<name>.radsec.*}, {@code .tacacs.tls.*}), what they leave out at the built-in
 * defaults, never {@code default}'s. Each reloads its files as {@code default}'s do.
 */
final class VirtualServerTls {

    /** By virtual server index; {@code null} where a virtual server uses {@code default}'s. */
    private final TlsCredentials[] credentials;

    private final List<String>[] versions;
    private final String[] names;

    @SuppressWarnings("unchecked")
    private VirtualServerTls(int size) {
        credentials = new TlsCredentials[size];
        versions = new List[size];
        names = new String[size];
    }

    /** The credentials of {@code family} ({@link VirtualServers#RADSEC_TLS}, {@link VirtualServers#TACACS_TLS}). */
    static VirtualServerTls of(VirtualServers servers, String family) {
        int size = 1;
        for (VirtualServers.VirtualServer v : servers.all()) {
            size = Math.max(size, v.index() + 1);
        }
        VirtualServerTls tls = new VirtualServerTls(size);
        for (VirtualServers.VirtualServer v : servers.all()) {
            if (v.index() == 0 || !v.ownCertificate(family)) {
                continue;
            }
            String prefix = "virtual-server." + v.name() + "." + family;
            Map<String, String> own = new TreeMap<>();
            v.tls().forEach((key, value) -> {
                if (key.startsWith(family)) {
                    own.put("virtual-server." + v.name() + "." + key, value); // errors name the virtual server's key
                }
            });
            Config config = Config.of(own);
            tls.credentials[v.index()] = TlsCredentials.from(
                    config,
                    prefix,
                    Path.of(config.string(prefix + "certificate")),
                    Path.of(config.string(prefix + "key")),
                    config.string(prefix + "ca"),
                    config.duration(prefix + "session.timeout", Duration.ofHours(1)));
            tls.versions[v.index()] = TlsCredentials.versions(config, prefix + "versions");
            tls.names[v.index()] = v.name();
        }
        return tls;
    }

    /** Virtual server {@code index}'s own credentials; {@code null}: it uses {@code default}'s. */
    TlsCredentials credentials(int index) {
        return index > 0 && index < credentials.length ? credentials[index] : null;
    }

    /** Virtual server {@code index}'s own TLS versions; {@code null}: it uses {@code default}'s. */
    List<String> versions(int index) {
        return index > 0 && index < versions.length ? versions[index] : null;
    }

    /** The virtual servers with credentials of their own, by name, in index order. */
    Map<String, TlsCredentials> byName() {
        Map<String, TlsCredentials> out = new java.util.LinkedHashMap<>();
        for (int i = 1; i < credentials.length; i++) {
            if (credentials[i] != null) {
                out.put(names[i], credentials[i]);
            }
        }
        return out;
    }
}

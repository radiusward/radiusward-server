/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * The configuration database's rows as a file would have them (ADR 0074, V6a, V6b): {@code virtual-server.<name>.<key>
 * = value}, and a catch-all's NAS entry with its secret opened from its seal.
 */
final class ConfigRowProperties {

    /** The settings keys of a catch-all (V6b), turned into its NAS entry. */
    static final String CATCH_ALL = "catch-all.";

    private final SecretSeal seal; // null without config.secrets.key-file: no catch-alls

    ConfigRowProperties(SecretSeal seal) {
        this.seal = seal;
    }

    /**
     * The name of the row a message is about: the one it names first, as a refusal starts with the key at fault
     * ("virtual-server.pier.accounting.port: … already taken by virtual-server.harbour…" is pier's, not harbour's).
     */
    static String rowOf(String message, Set<String> names) {
        if (message == null) {
            return null;
        }
        String first = null;
        int at = Integer.MAX_VALUE;
        for (String name : names) {
            for (String mention : List.of(
                    "virtual-server." + name + ".",
                    "virtual-server." + name + ":",
                    "nas." + catchAllEntry(name) + ".")) {
                int i = message.indexOf(mention);
                if (i >= 0 && i < at) {
                    at = i;
                    first = name;
                }
            }
        }
        return first;
    }

    /**
     * The rows' settings as a file would have them: {@code virtual-server.<name>.<key> = value}, and a catch-all's NAS
     * entry with its secret opened (V6b).
     */
    Map<String, String> properties(Map<String, ConfigRow> rows, Config file) {
        Map<String, String> out = new LinkedHashMap<>();
        rows.values().forEach(r -> out.putAll(of(r, file)));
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
    Map<String, String> of(ConfigRow r, Config file) {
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
}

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
 * The configuration database's rows as a file would have them: {@code virtual-server.<name>.<key> = value} and a
 * catch-all's NAS entry with its secret opened from its seal (ADR 0074, V6a, V6b); {@code nas.<name>.<key> = value} for
 * a NAS entry's row, its secrets opened (ADR 0075).
 */
final class ConfigRowProperties {

    /** The settings keys of a catch-all (V6b), turned into its NAS entry. */
    static final String CATCH_ALL = "catch-all.";

    /** The secrets a NAS row may have: sealed in their own table, never in its settings (ADR 0075). */
    static final java.util.SortedSet<String> NAS_SECRETS = java.util.Collections.unmodifiableSortedSet(
            new java.util.TreeSet<>(Set.of("secret", "radsec.secret", "dtls.secret", "tacacs.key", "coa.secret")));

    /** A NAS row's name: letters, digits, {@code -} and {@code _}, at most 63, starting with a letter or digit. */
    static final java.util.regex.Pattern NAS_NAME = java.util.regex.Pattern.compile("[A-Za-z0-9][A-Za-z0-9_-]{0,62}");

    /** What a NAS row's secret {@code key} is sealed to: its entry and key, so a value moved elsewhere does not open. */
    static String nasBinding(String name, String key) {
        return "nas/" + name + "/" + key;
    }

    /** Whether a NAS setting is a secret, or a rotation's previous secret, which a row never holds in its settings. */
    static boolean secretSetting(String key) {
        return NAS_SECRETS.contains(key) || key.startsWith("secret.");
    }

    /**
     * Whether a virtual server's setting is a secret, sealed apart and never returned (V6e): an {@code auth.*}, {@code
     * proxy.*} or {@code home.*} key naming a password, a secret or a token ({@code auth.store.ldap.bind.password},
     * {@code auth.store.portal.token}, a home server's {@code home.a.secret}), and the keys {@code auth.cui.key} and
     * {@code auth.eap.sim.pseudonym.keys}. A {@code .key} of TLS is the path of a file, not a secret.
     */
    static boolean virtualServerSecret(String key) {
        if (key.equals("api.token") || key.equals("api.token.previous")) {
            return true; // its own API token, and the one a rotation replaced (ADR 0074, V4c, amended)
        }
        if (!key.startsWith("auth.") && !key.startsWith("proxy.") && !key.startsWith("home.")) {
            return false;
        }
        String last = key.substring(key.lastIndexOf('.') + 1).toLowerCase(java.util.Locale.ROOT);
        return last.contains("password")
                || last.contains("secret")
                || last.equals("token")
                || key.equals("auth.cui.key")
                || key.equals("auth.eap.sim.pseudonym.keys");
    }

    /** What a virtual server's secret setting {@code key} is sealed to: its virtual server and key. */
    static String virtualServerBinding(String name, String key) {
        return "virtual-server/" + name + "/" + key;
    }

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
            List<String> mentions = name.startsWith(ConfigRow.NAS_KEY)
                    ? List.of(
                            "nas." + name.substring(ConfigRow.NAS_KEY.length()) + ".",
                            "nas." + name.substring(ConfigRow.NAS_KEY.length()) + ":")
                    : List.of(
                            "virtual-server." + name + ".",
                            "virtual-server." + name + ":",
                            "nas." + catchAllEntry(name) + ".");
            for (String mention : mentions) {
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
        if (r.isNas()) {
            return nas(r, file);
        }
        Map<String, String> out = new LinkedHashMap<>();
        Map<String, String> catchAll = new TreeMap<>();
        r.settings().forEach((k, v) -> {
            if (k.startsWith(CATCH_ALL)) {
                catchAll.put(k.substring(CATCH_ALL.length()), v);
            } else {
                out.put("virtual-server." + r.name() + "." + k, v);
            }
        });
        for (String token : List.of("api.token", "api.token.previous")) {
            if (r.settings().containsKey(token)) { // a token is a sealed secret, never a plain setting
                throw new ConfigException("virtual-server." + r.name() + "." + token + ": a secret: rotate it"
                        + " (api-token/rotate), or give it as a secret");
            }
        }
        for (Map.Entry<String, String> e : new TreeMap<>(r.secrets()).entrySet()) { // V6e: opened from their seals
            String key = "virtual-server." + r.name() + "." + e.getKey();
            if (!virtualServerSecret(e.getKey())) {
                throw new ConfigException(key + ": not a secret setting; secrets are auth.*, proxy.* and"
                        + " home.* passwords, secrets and tokens");
            }
            if (r.settings().containsKey(e.getKey())) {
                throw new ConfigException(key + ": both a setting and a sealed secret; keep the secret only");
            }
            if (seal == null) {
                throw new ConfigException(key + ": needs config.secrets.key-file, which seals it");
            }
            out.put(
                    key,
                    seal.open(
                            virtualServerBinding(r.name(), e.getKey()),
                            java.util.Base64.getDecoder().decode(e.getValue())));
        }
        if (catchAll.isEmpty()) {
            return out;
        }
        String key = "virtual-server." + r.name() + "." + CATCH_ALL;
        for (String k : catchAll.keySet()) {
            if (!Set.of("address", "identity", "vendor", "unknown").contains(k)) {
                throw new ConfigException(
                        key + k + ": unknown; a catch-all takes address, identity, vendor and unknown");
            }
        }
        String address = catchAll.getOrDefault("address", "").trim();
        if (!r.settings().containsKey("accounting.port")) {
            throw new ConfigException(key + "address: a catch-all is RADIUS over UDP: needs virtual-server." + r.name()
                    + ".accounting.port");
        }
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
        if (catchAll.containsKey("unknown")) { // allow or refuse the devices not registered (ADR 0077)
            out.put(entry + "devices.unknown", catchAll.get("unknown"));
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

    /**
     * A NAS entry's row as properties (ADR 0075): {@code nas.<name>.<key> = value} for its settings, its secrets opened
     * from their seals. Refused: a name the file has, a secret among its settings, a secret without the key file.
     */
    Map<String, String> nas(ConfigRow r, Config file) {
        String prefix = "nas." + r.name() + ".";
        if (!NAS_NAME.matcher(r.name()).matches()) {
            throw new ConfigException("nas." + r.name() + ": a name of letters, digits, - and _, at most 63, starting"
                    + " with a letter or digit");
        }
        if (file != null && file.names("nas").contains(r.name())) {
            throw new ConfigException(
                    "nas." + r.name() + ": defined in the configuration file too; a NAS entry lives in"
                            + " one place, the file's is used");
        }
        Map<String, String> out = new LinkedHashMap<>();
        new TreeMap<>(r.settings()).forEach((k, v) -> {
            if (secretSetting(k)) {
                throw new ConfigException(prefix + k + ": a secret; set it through the API's secrets, which seals it");
            }
            out.put(prefix + k, v);
        });
        for (Map.Entry<String, String> e : new TreeMap<>(r.secrets()).entrySet()) {
            if (!NAS_SECRETS.contains(e.getKey())) {
                throw new ConfigException(
                        prefix + e.getKey() + ": not a secret a NAS entry has; one of " + NAS_SECRETS);
            }
            if (seal == null) {
                throw new ConfigException(prefix + e.getKey() + ": needs config.secrets.key-file, which seals it");
            }
            out.put(
                    prefix + e.getKey(),
                    seal.open(
                            nasBinding(r.name(), e.getKey()),
                            java.util.Base64.getDecoder().decode(e.getValue())));
        }
        return out;
    }
}

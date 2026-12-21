/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * NAS entries from {@code nas.<name>.*}: address or CIDR range (IPv4 or IPv6), or none for an entry identified by its
 * RadSec or DTLS certificate; secret, id, vendor, Message-Authenticator policies, how devices behind a range are told
 * apart, idle timeout. Every mistake is a {@link ConfigException} naming its key.
 */
final class NasConfig {

    private NasConfig() {}

    /** The entries of {@code nas.<name>.*}, without {@code nas.dynamic.*}. */
    static List<NasClient> entries(Config config) {
        List<NasClient> clients = new ArrayList<>();
        for (String name : config.names("nas")) {
            if (name.equals("dynamic")) {
                continue; // nas.dynamic.*: entries looked up on demand, not one entry
            }
            String prefix = "nas." + name + ".";
            String address = config.string(prefix + "address", "").trim();
            boolean byCertificate = address.isEmpty();
            if (byCertificate
                    && !byCertificate(config, prefix, "radsec")
                    && !byCertificate(config, prefix, "dtls")
                    && !byCertificate(config, prefix, "tacacs")) {
                throw new ConfigException(prefix + "address: required, unless the entry is identified by its RadSec,"
                        + " DTLS or TACACS+ certificate (" + prefix + "radsec = true and " + prefix
                        + "radsec.identity, "
                        + prefix + "dtls = true and " + prefix + "dtls.identity, or " + prefix + "tacacs = true and "
                        + prefix + "tacacs.identity)");
            }
            int slash = address.indexOf('/');
            String host = slash < 0 ? address : address.substring(0, slash);
            boolean v6 = !byCertificate && host.indexOf(':') >= 0;
            int prefixLength = byCertificate
                    ? -1
                    : slash < 0 ? (v6 ? 128 : 32) : parsePrefix(prefix, address.substring(slash + 1), v6 ? 128 : 32);
            int network = byCertificate || v6 ? 0 : ipv4(prefix + "address", host);
            byte[] network6 = v6 ? ipv6(prefix + "address", host) : null;
            // nas.<name>.udp = false: not reached over UDP (its RADIUS over TCP, RadSec, DTLS or TACACS+ only); then a
            // shared secret only for plain TCP, which signs with it as UDP does
            boolean udp = config.bool(prefix + "udp", true);
            boolean tcp = config.bool(prefix + "tcp", false);
            if (!udp
                    && !byCertificate
                    && !tcp
                    && !config.bool(prefix + "radsec", false)
                    && !config.bool(prefix + "dtls", false)
                    && !config.bool(prefix + "tacacs", false)
                    && !config.has(prefix + "tacacs.key")) {
                throw new ConfigException(prefix + "udp: false leaves it no transport; it needs tcp, radsec, dtls,"
                        + " tacacs or tacacs.key = true, or UDP");
            }
            boolean secretNeeded = !byCertificate && (udp || tcp);
            byte[] secret = (secretNeeded ? config.string(prefix + "secret") : config.string(prefix + "secret", ""))
                    .getBytes(StandardCharsets.UTF_8);
            NasClient.MessageAuthenticatorPolicy policy = config.enumValue(
                    prefix + "message-authenticator",
                    NasClient.MessageAuthenticatorPolicy.class,
                    NasClient.MessageAuthenticatorPolicy.OPTIONAL);
            int id = config.integer(prefix + "id", fnv1a(name));
            NasClient.Identity[] identity = identity(prefix, config.string(prefix + "identity", "source-ip"));
            if (prefixLength == 0 && identity.length == 0) {
                throw new ConfigException(prefix + "address: " + address + " accepts every source address, so the"
                        + " devices behind it must be told apart: set " + prefix + "identity (e.g. nas-identifier,"
                        + " called-station-id)");
            }
            NasClient client = new NasClient(
                    name,
                    id,
                    network,
                    prefixLength,
                    secret,
                    config.string(prefix + "vendor", "default").toLowerCase(Locale.ROOT),
                    policy,
                    identity,
                    idleMinutes(prefix, config),
                    config.enumValue(
                            prefix + "access.message-authenticator",
                            NasClient.MessageAuthenticatorPolicy.class,
                            NasClient.MessageAuthenticatorPolicy.REQUIRED),
                    network6);
            if (!udp) {
                client = client.withUdp(false);
            }
            clients.add(previousSecret(config, prefix, client));
        }
        return clients;
    }

    /**
     * The entries that refuse every device they have not registered ({@code nas.<name>.devices.unknown = refuse},
     * ADR 0077): only entries that tell devices apart by the MAC in Called-Station-Id.
     */
    static java.util.Set<String> refusingUnknown(Config config, List<NasClient> clients) {
        java.util.Set<String> out = new java.util.TreeSet<>();
        for (NasClient c : clients) {
            String key = "nas." + c.name() + ".devices.unknown";
            if (config.choice(key, "allow", "allow", "refuse").equals("refuse")) {
                if (!c.identifiesByMac()) {
                    throw new ConfigException(key + ": refuse needs nas." + c.name() + ".identity to include"
                            + " called-station-id, which tells its devices apart");
                }
                out.add(c.name());
            }
        }
        return java.util.Set.copyOf(out);
    }

    /**
     * The virtual server of every entry by name ({@code nas.<name>.virtual-server}, {@code default} when absent): its
     * index in {@code names} ({@link VirtualServers#names}). An entry of another virtual server is reached over UDP on
     * that virtual server's ports only, so it needs an address and none of the other transports (ADR 0074, V1).
     */
    static Map<String, Integer> virtualServers(Config config, List<NasClient> clients, Map<String, Integer> indexes) {
        Map<String, Integer> of = new HashMap<>();
        for (NasClient c : clients) {
            String prefix = "nas." + c.name() + ".";
            String vs = config.string(prefix + "virtual-server", VirtualServers.DEFAULT)
                    .trim();
            Integer found = indexes.get(vs);
            if (found == null) {
                throw new ConfigException(prefix + "virtual-server: no virtual server " + vs + "; known: "
                        + String.join(", ", indexes.keySet()));
            }
            int index = found;
            if (index > 0) {
                String own = "virtual-server." + vs + ".";
                boolean radsec = config.has(own + "radsec.port");
                boolean dtls = config.has(own + "dtls.port");
                boolean tacacsTls = config.has(own + "tacacs.tls.port");
                if (c.certificateOnly()
                        && !(radsec && config.bool(prefix + "radsec", false))
                        && !(dtls && config.bool(prefix + "dtls", false))
                        && !(tacacsTls && config.bool(prefix + "tacacs", false))) {
                    throw new ConfigException(prefix + "virtual-server: an entry of " + vs + " needs an address, or"
                            + " radsec = true and " + own + "radsec.port (or dtls and " + own + "dtls.port, tacacs and "
                            + own + "tacacs.tls.port) to be found by its certificate");
                }
                if (config.bool(prefix + "tacacs", false) && !tacacsTls) {
                    throw new ConfigException(
                            prefix + "tacacs: " + vs + " has no TACACS+ TLS port; set " + own + "tacacs.tls.port");
                }
                if (config.has(prefix + "tacacs.key") && !config.has(own + "tacacs.plain.port")) {
                    throw new ConfigException(prefix + "tacacs.key: " + vs + " has no plain TACACS+ port; set " + own
                            + "tacacs.plain.port");
                }
                if (config.bool(prefix + "dtls", false) && !dtls) {
                    throw new ConfigException(prefix + "dtls: " + vs + " has no DTLS port; set " + own + "dtls.port");
                }
                if (config.bool(prefix + "radsec", false) && !radsec) {
                    throw new ConfigException(
                            prefix + "radsec: " + vs + " has no RadSec port; set " + own + "radsec.port");
                }
                if (config.bool(prefix + "tcp", false) && !config.has(own + "tcp.auth.port")) {
                    throw new ConfigException(prefix + "tcp: " + vs + " has no TCP ports; set " + own + "tcp.auth.port"
                            + " and " + own + "tcp.accounting.port");
                }
            }
            of.put(c.name(), index);
        }
        return of;
    }

    /**
     * {@code secret.previous} and {@code secret.previous.until} (ADR 0074, V2c): the secret before a rotation,
     * accepted until that time (ISO-8601, e.g. {@code 2026-12-16T10:40:00Z}) while the devices are moved to the new
     * one. Both or neither; never the current secret again.
     */
    static NasClient previousSecret(Config config, String prefix, NasClient client) {
        boolean previous = config.has(prefix + "secret.previous");
        boolean until = config.has(prefix + "secret.previous.until");
        if (!previous && !until) {
            return client;
        }
        if (!previous || !until) {
            throw new ConfigException(prefix + (previous ? "secret.previous.until" : "secret.previous")
                    + ": required with " + prefix + (previous ? "secret.previous" : "secret.previous.until")
                    + ": the previous secret is accepted until a set time");
        }
        byte[] old = config.string(prefix + "secret.previous").getBytes(StandardCharsets.UTF_8);
        if (old.length == 0 || java.util.Arrays.equals(old, client.secret())) {
            throw new ConfigException(
                    prefix + "secret.previous: the secret before the rotation, not empty and not" + " the current one");
        }
        java.time.Instant end;
        try {
            end = java.time.Instant.parse(
                    config.string(prefix + "secret.previous.until").trim());
        } catch (java.time.format.DateTimeParseException e) {
            throw new ConfigException(
                    prefix + "secret.previous.until: a time such as 2026-12-16T10:40:00Z, got "
                            + config.string(prefix + "secret.previous.until"),
                    e);
        }
        return client.withPrevious(old, end.toEpochMilli());
    }

    /** An entry without an address, known by the {@code identity} of its {@code transport} certificate. */
    private static boolean byCertificate(Config config, String prefix, String transport) {
        return config.bool(prefix + transport, false)
                && !config.string(prefix + transport + ".identity", "").isBlank();
    }

    /** The default id of an entry: FNV-1a of its name, the same on every RADIUS server. */
    static int fnv1a(String name) {
        int h = 0x811c9dc5;
        for (byte b : name.getBytes(StandardCharsets.UTF_8)) {
            h ^= b & 0xFF;
            h *= 0x01000193;
        }
        return h;
    }

    /** {@code nas.<name>.idle.timeout} in whole minutes, 1 to 65535; 0 when not set (the cluster default). */
    static int idleMinutes(String prefix, Config config) {
        if (!config.has(prefix + "idle.timeout")) {
            return 0;
        }
        java.time.Duration d = config.duration(prefix + "idle.timeout", java.time.Duration.ZERO);
        if (d.toSeconds() % 60 != 0 || d.toMinutes() < 1 || d.toMinutes() > 65_535) {
            throw new ConfigException(prefix + "idle.timeout: whole minutes from 1m to 65535m (about 3 interim"
                    + " intervals), got " + d);
        }
        return (int) d.toMinutes();
    }

    /** {@code source-ip} (empty) or a list of distinct device attributes, first present wins. */
    static NasClient.Identity[] identity(String prefix, String text) {
        List<NasClient.Identity> list = new ArrayList<>();
        String[] parts = text.split(",");
        for (String part : parts) {
            String v = part.trim().toLowerCase(Locale.ROOT);
            if (v.equals("source-ip")) {
                if (parts.length > 1) {
                    throw new ConfigException(prefix + "identity: source-ip cannot be combined with attributes");
                }
                return new NasClient.Identity[0];
            }
            NasClient.Identity match = null;
            for (NasClient.Identity i : NasClient.Identity.values()) {
                if (i.configName().equals(v)) {
                    match = i;
                }
            }
            if (match == null) {
                throw new ConfigException(prefix + "identity: unknown value \"" + v
                        + "\"; expected source-ip or a list of nas-identifier, called-station-id, nas-ip-address");
            }
            if (list.contains(match)) {
                throw new ConfigException(prefix + "identity: " + v + " listed twice");
            }
            list.add(match);
        }
        return list.toArray(NasClient.Identity[]::new);
    }

    private static int parsePrefix(String key, String text, int max) {
        try {
            int p = Integer.parseInt(text);
            if (p < 0 || p > max) {
                throw new NumberFormatException();
            }
            return p;
        } catch (NumberFormatException e) {
            throw new ConfigException(key + "address: invalid prefix length /" + text);
        }
    }

    /** An IPv6 literal (no host names), 16 bytes. */
    static byte[] ipv6(String key, String text) {
        if (!text.matches("[0-9A-Fa-f:.]+") || text.indexOf(':') < 0) {
            throw new ConfigException(key + ": expected an IPv6 address or CIDR range, got \"" + text + "\"");
        }
        try {
            byte[] b = InetAddress.getByName(text).getAddress();
            if (b.length != 16) {
                throw new ConfigException(key + ": " + text + " is not an IPv6 address");
            }
            return b;
        } catch (UnknownHostException e) {
            throw new ConfigException(key + ": invalid address " + text, e);
        }
    }

    static int ipv4(String key, String text) {
        if (!text.matches("\\d{1,3}(\\.\\d{1,3}){3}")) {
            throw new ConfigException(key + ": expected an IPv4 address or CIDR range, got \"" + text + "\"");
        }
        try {
            return InetAddress.getByName(text).hashCode();
        } catch (UnknownHostException e) {
            throw new ConfigException(key + ": invalid address " + text, e);
        }
    }
}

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
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;

/**
 * Proxying (ADR 0037): {@code realm.<id>.*} sends the users of a realm to a pool of home servers instead of the
 * identity stores, {@code pool.<id>.*} and {@code home.<id>.*} describe them, {@code proxy.*} the timing. A user
 * without a configured realm is decided locally; a realm is either local or proxied, never both.
 *
 * <pre>
 * proxy.enabled = true
 * home.partner-a.address = 192.0.2.10        # port 1812 (2083 with transport = tls or dtls)
 * home.partner-a.secret  = ${env:PARTNER_SECRET}
 * pool.partner.servers   = partner-a, partner-b
 * pool.partner.type      = failover          # or load-balance (per device, so an EAP conversation stays put)
 * realm.partner.name     = partner.example   # user@partner.example and PARTNER.EXAMPLE&#92;user
 * realm.partner.pool     = partner
 * realm.partner.strip    = false
 * realm.partner.pre-proxy.add = Operator-Name = "1example.net"   # ADR 0055
 * </pre>
 *
 * @param enabled {@code proxy.enabled}
 * @param timeout how long to wait for a home server's answer before sending again ({@code proxy.timeout})
 * @param retries how many times a request is sent again to the same home server ({@code proxy.retries})
 * @param deadAfter a home server that answered nothing for this long while requests were sent is dead
 *     ({@code proxy.dead.after}); it gets no requests until it answers a Status-Server again
 * @param statusInterval how often Status-Server probes go to every home server ({@code proxy.status.interval})
 * @param pending proxied Access-Requests in flight at once ({@code proxy.pending})
 * @param requireMessageAuthenticator answers without a Message-Authenticator are ignored
 *     ({@code proxy.require.message-authenticator}, BlastRADIUS)
 * @param coaPort where CoA and Disconnect-Requests from home servers with {@code home.<id>.coa = true} are received
 *     and relayed to the NAS ({@code proxy.coa.port}, 3799; ADR 0043); no listener without such a home server
 * @param inner whether a tunnel (PEAP, TTLS, TEAP) for an inner user of a proxied realm ends here and only the inner
 *     credential goes to the realm's home servers ({@code proxy.inner}, ADR 0044)
 * @param refuseUnknownRealms a User-Name of a realm no entry names and not among {@code localRealms} is rejected at
 *     once, before the identity stores are asked ({@code proxy.unknown.realms = reject}, ADR 0079)
 * @param localRealms the realms decided here ({@code proxy.local.realms}), case-folded bytes
 */
public record ProxyConfig(
        boolean enabled,
        Duration timeout,
        int retries,
        Duration deadAfter,
        Duration statusInterval,
        int pending,
        List<Realm> realms,
        Map<String, Pool> pools,
        Map<String, Home> homes,
        Discovery discovery,
        boolean requireMessageAuthenticator,
        int coaPort,
        boolean inner,
        boolean refuseUnknownRealms,
        List<byte[]> localRealms) {

    public static final ProxyConfig DISABLED = new ProxyConfig(
            false,
            Duration.ofSeconds(3),
            2,
            Duration.ofSeconds(30),
            Duration.ofSeconds(10),
            1024,
            List.of(),
            Map.of(),
            Map.of(),
            Discovery.OFF,
            true,
            3799,
            false,
            false,
            List.of());

    /**
     * @param name the realm in lower case, {@code *} for every realm no other entry names
     * @param pool the pool its users go to; {@code null} with {@code discover}
     * @param strip whether the home server gets the user name without the realm
     * @param discover find the home servers in DNS (RFC 7585) instead of a pool ({@code realm.<id>.discover})
     * @param rewrite attributes removed and added on the way to and from its home servers (ADR 0055)
     */
    public record Realm(
            String name, byte[] nameBytes, String pool, boolean strip, boolean discover, ProxyRewrite rewrite) {

        public Realm(String name, byte[] nameBytes, String pool, boolean strip, boolean discover) {
            this(name, nameBytes, pool, strip, discover, ProxyRewrite.NONE);
        }
    }

    /** @param loadBalance {@code pool.<id>.type = load-balance}: spread by device, else the first one alive */
    public record Pool(String name, List<String> servers, boolean loadBalance) {}

    /**
     * A home server.
     *
     * @param tls {@code home.<id>.transport = tls} (RadSec, RFC 6614); the secret defaults to {@code radsec}
     * @param certificate our client certificate and key (PEM) for TLS
     * @param ca the CAs the home server's certificate must chain to
     * @param serverName a name the home server's certificate must carry; {@code null}: the configured host name
     * @param coa whether it may send CoA and Disconnect-Requests for its users to us ({@code home.<id>.coa}, UDP)
     */
    public record Home(
            String name,
            InetAddress address,
            String host,
            int port,
            byte[] secret,
            boolean tls,
            Path certificate,
            Path key,
            Path ca,
            String serverName,
            boolean coa,
            Transport transport) {

        /** UDP or TLS, as before TCP and DTLS (ADR 0055). */
        public Home(
                String name,
                InetAddress address,
                String host,
                int port,
                byte[] secret,
                boolean tls,
                Path certificate,
                Path key,
                Path ca,
                String serverName,
                boolean coa) {
            this(
                    name,
                    address,
                    host,
                    port,
                    secret,
                    tls,
                    certificate,
                    key,
                    ca,
                    serverName,
                    coa,
                    tls ? Transport.TLS : Transport.UDP);
        }

        /** Whether it is relayed CoA: a UDP home server allowed to send it. */
        boolean relaysCoa() {
            return coa && transport == Transport.UDP;
        }
    }

    /** {@code home.<id>.transport} (ADR 0037, 0055). */
    public enum Transport {
        UDP,
        TLS,
        TCP,
        DTLS
    }

    /** Whether CoA from home servers is relayed: a home server allows it. */
    boolean coaRelay() {
        return enabled && homes.values().stream().anyMatch(Home::relaysCoa);
    }

    /**
     * RFC 7585 dynamic discovery ({@code proxy.discovery.*}), for realms with {@code discover = true}: TLS home servers
     * from NAPTR and SRV records.
     *
     * @param dnsServer a DNS server to ask instead of the system's ({@code proxy.discovery.dns.server}, tests)
     * @param ttl how long a lookup is kept; a failed one for {@code negativeTtl}
     */
    public record Discovery(
            String dnsServer, Duration ttl, Duration negativeTtl, Path certificate, Path key, Path ca, byte[] secret) {
        public static final Discovery OFF =
                new Discovery(null, Duration.ofHours(1), Duration.ofMinutes(5), null, null, null, null);
    }

    /** Looks a home server's host name up; tests pass their own instead of the system's DNS. */
    @FunctionalInterface
    interface Resolver {
        InetAddress resolve(String host) throws UnknownHostException;
    }

    public static ProxyConfig from(Config config) {
        return from(config, InetAddress::getByName);
    }

    static ProxyConfig from(Config config, Resolver resolver) {
        if (!config.bool("proxy.enabled", false)) {
            return DISABLED;
        }
        Map<String, Home> homes = new TreeMap<>();
        for (String id : config.names("home")) {
            homes.put(id, home(config, id, resolver));
        }
        Map<String, Pool> pools = pools(config, homes.keySet());
        List<Realm> realms = realms(config, pools.keySet());
        boolean anyDiscovery = realms.stream().anyMatch(Realm::discover);
        return new ProxyConfig(
                true,
                config.duration("proxy.timeout", Duration.ofSeconds(3)),
                config.integer("proxy.retries", 2, 0, 10),
                config.duration("proxy.dead.after", Duration.ofSeconds(30)),
                config.duration("proxy.status.interval", Duration.ofSeconds(10)),
                config.atLeast("proxy.pending", 1024, 1),
                realms,
                pools,
                Map.copyOf(homes),
                anyDiscovery ? discovery(config) : Discovery.OFF,
                config.bool("proxy.require.message-authenticator", true),
                config.port("proxy.coa.port", 3799),
                config.bool("proxy.inner", false),
                refuseUnknown(config, realms),
                localRealms(config));
    }

    /** {@code proxy.unknown.realms}: {@code local} (the default) or {@code reject}; refused beside a {@code *} realm. */
    private static boolean refuseUnknown(Config config, List<Realm> realms) {
        boolean reject = config.choice("proxy.unknown.realms", "local", "local", "reject")
                .equals("reject");
        if (reject && realms.stream().anyMatch(r -> r.name().equals("*"))) {
            throw new io.radiusward.common.config.ConfigException("proxy.unknown.realms: reject, but realm *"
                    + " takes every realm no other entry names: there is none left to reject");
        }
        return reject;
    }

    private static List<byte[]> localRealms(Config config) {
        List<byte[]> out = new java.util.ArrayList<>();
        for (String r : config.list("proxy.local.realms", List.of())) {
            String name = r.trim().toLowerCase(java.util.Locale.ROOT);
            if (name.isEmpty() || name.contains("@") || name.contains("\\") || name.equals("*")) {
                throw new io.radiusward.common.config.ConfigException("proxy.local.realms: " + r + " is no realm name");
            }
            out.add(name.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        }
        return List.copyOf(out);
    }

    /**
     * Whether a User-Name with no proxied realm is rejected here (ADR 0079): it names a realm ({@code user@realm} or
     * {@code REALM}&#92;{@code user}) that is not among {@link #localRealms}, and unknown realms are refused. A name
     * without a realm is never. Call only when {@link #realmOf} found none. Without allocation.
     */
    boolean refuses(org.agrona.DirectBuffer name, int offset, int length) {
        if (!refuseUnknownRealms) {
            return false;
        }
        int at = -1;
        int backslash = -1;
        for (int i = 0; i < length; i++) {
            byte b = name.getByte(offset + i);
            if (b == '@') {
                at = i;
            } else if (b == '\\' && backslash < 0) {
                backslash = i;
            }
        }
        int start;
        int end;
        if (at >= 0) {
            start = at + 1;
            end = length;
        } else if (backslash > 0) {
            start = 0;
            end = backslash;
        } else {
            return false;
        }
        if (end <= start) {
            return false; // "alice@": no realm
        }
        for (int i = 0; i < localRealms.size(); i++) {
            if (equalsIgnoreCase(name, offset + start, end - start, localRealms.get(i))) {
                return false;
            }
        }
        return true;
    }

    /** The pools ({@code pool.<id>.*}), each of home servers among {@code homes}. */
    static Map<String, Pool> pools(Config config, java.util.Set<String> homes) {
        Map<String, Pool> pools = new TreeMap<>();
        for (String id : config.names("pool")) {
            String prefix = "pool." + id + ".";
            List<String> servers = config.list(prefix + "servers");
            if (servers.isEmpty()) {
                throw new ConfigException(prefix + "servers: at least one home server");
            }
            for (String s : servers) {
                if (!homes.contains(s)) {
                    throw new ConfigException(prefix + "servers: no home." + s + ".*");
                }
            }
            String type = config.choice(prefix + "type", "failover", "failover", "load-balance");
            pools.put(id, new Pool(id, servers, type.equals("load-balance")));
        }
        return Map.copyOf(pools);
    }

    /**
     * The proxied realms ({@code realm.<id>.*}), each with a pool among {@code pools} or discovered; sorted by name,
     * {@code *} last.
     */
    static List<Realm> realms(Config config, java.util.Set<String> pools) {
        List<Realm> realms = new ArrayList<>();
        for (String id : config.names("realm")) {
            String prefix = "realm." + id + ".";
            String name = config.string(prefix + "name", id).trim().toLowerCase(Locale.ROOT);
            boolean discover = config.bool(prefix + "discover", false);
            String pool = config.string(prefix + "pool", "").trim();
            if (!discover && !pools.contains(pool)) {
                throw new ConfigException(prefix + "pool: no pool." + pool + ".* (or set " + prefix + "discover)");
            }
            if (discover && name.equals("*")) {
                throw new ConfigException(prefix + "discover: needs a realm name, not *");
            }
            realms.add(new Realm(
                    name,
                    name.getBytes(StandardCharsets.UTF_8),
                    discover ? null : pool,
                    config.bool(prefix + "strip", false),
                    discover,
                    ProxyRewrite.from(config, prefix)));
        }
        if (realms.isEmpty()) {
            throw new ConfigException("proxy.enabled: no realm.<id>.name to proxy");
        }
        realms.sort((a, b) ->
                a.name().equals("*") ? 1 : b.name().equals("*") ? -1 : a.name().compareTo(b.name()));
        return List.copyOf(realms);
    }

    static Home home(Config config, String id, Resolver resolver) {
        String prefix = "home." + id + ".";
        Transport transport = switch (config.choice(prefix + "transport", "udp", "udp", "tls", "tcp", "dtls")) {
            case "tls" -> Transport.TLS;
            case "tcp" -> Transport.TCP;
            case "dtls" -> Transport.DTLS;
            default -> Transport.UDP;
        };
        boolean tls = transport == Transport.TLS;
        boolean secured = tls || transport == Transport.DTLS;
        String address = config.string(prefix + "address").trim();
        int colon = address.lastIndexOf(':');
        String host = colon > 0 && address.indexOf(':') == colon ? address.substring(0, colon) : address;
        int port;
        try {
            port = colon > 0 && address.indexOf(':') == colon
                    ? io.radiusward.units.Units.port(address.substring(colon + 1))
                    : config.port(prefix + "port", secured ? 2083 : 1812);
        } catch (IllegalArgumentException e) {
            throw new ConfigException(prefix + "address: " + e.getMessage());
        }
        String secret = config.string(
                prefix + "secret",
                tls
                        ? RadsecConfig.DEFAULT_SECRET
                        : transport == Transport.DTLS ? RadsecConfig.DEFAULT_DTLS_SECRET : "");
        if (secret.isEmpty()) {
            throw new ConfigException(prefix + "secret: required over UDP and TCP");
        }
        InetAddress resolved;
        try {
            resolved = resolver.resolve(host);
        } catch (UnknownHostException e) {
            throw new ConfigException(prefix + "address: unknown host " + host, e);
        }
        if (secured && config.string(prefix + "tls.ca", "").isBlank()) {
            throw new ConfigException(prefix + "tls.ca: required, the home server's certificate must be checked");
        }
        String name = config.string(prefix + "tls.name", "").trim();
        return new Home(
                id,
                resolved,
                host,
                port,
                secret.getBytes(StandardCharsets.UTF_8),
                tls,
                config.optionalPath(prefix + "tls.certificate"),
                config.optionalPath(prefix + "tls.key"),
                config.optionalPath(prefix + "tls.ca"),
                name.isEmpty() ? null : name,
                coa(config, prefix, transport != Transport.UDP),
                transport);
    }

    private static boolean coa(Config config, String prefix, boolean tls) {
        boolean coa = config.bool(prefix + "coa", false);
        if (coa && tls) {
            throw new ConfigException(prefix + "coa: CoA from home servers is relayed over UDP only");
        }
        return coa;
    }

    private static Discovery discovery(Config config) {
        String ca = config.string("proxy.discovery.tls.ca", "");
        if (ca.isBlank()) {
            throw new ConfigException("proxy.discovery.tls.ca: required, discovered servers must be checked");
        }
        String dns = config.string("proxy.discovery.dns.server", "").trim();
        return new Discovery(
                dns.isEmpty() ? null : dns,
                config.duration("proxy.discovery.ttl", Duration.ofHours(1)),
                config.duration("proxy.discovery.negative.ttl", Duration.ofMinutes(5)),
                config.optionalPath("proxy.discovery.tls.certificate"),
                config.optionalPath("proxy.discovery.tls.key"),
                Path.of(ca),
                config.string("proxy.discovery.secret", RadsecConfig.DEFAULT_SECRET)
                        .getBytes(StandardCharsets.UTF_8));
    }

    /**
     * The realm of a User-Name, matched without allocation: {@code user@realm} or {@code REALM}&#92;{@code user}, case-folded;
     * {@code *} for any other realm. {@code null}: no proxied realm, decided locally.
     */
    Realm realmOf(org.agrona.DirectBuffer name, int offset, int length) {
        int at = -1;
        int backslash = -1;
        for (int i = 0; i < length; i++) {
            byte b = name.getByte(offset + i);
            if (b == '@') {
                at = i;
            } else if (b == '\\' && backslash < 0) {
                backslash = i;
            }
        }
        int start;
        int end;
        if (at >= 0) {
            start = at + 1;
            end = length;
        } else if (backslash > 0) {
            start = 0;
            end = backslash;
        } else {
            return null;
        }
        Realm any = null;
        for (Realm r : realms) {
            if (r.name().equals("*")) {
                any = r;
            } else if (equalsIgnoreCase(name, offset + start, end - start, r.nameBytes())) {
                return r;
            }
        }
        return end > start ? any : null;
    }

    private static boolean equalsIgnoreCase(org.agrona.DirectBuffer name, int offset, int length, byte[] lower) {
        if (length != lower.length) {
            return false;
        }
        for (int i = 0; i < length; i++) {
            int c = name.getByte(offset + i);
            if (c >= 'A' && c <= 'Z') {
                c += 'a' - 'A';
            }
            if (c != lower[i]) {
                return false;
            }
        }
        return true;
    }
}

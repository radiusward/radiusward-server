/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import java.util.regex.Pattern;

/**
 * The virtual servers of this RADIUS server (ADR 0074): {@code default}, today's configuration, and the ones of
 * {@code virtual-server.<name>.*}, each on UDP ports of its own. The port a request arrives on decides which one
 * answers it; its NAS entries are those with {@code nas.<name>.virtual-server = <name>}.
 *
 * <pre>
 * virtual-server.harbour-guests.accounting.port = 21813
 * virtual-server.harbour-guests.auth.port       = 21812     # with server.auth.enabled
 * virtual-server.harbour-guests.listen.host     = 0.0.0.0   # default: server.listen.host
 * nas.harbour-aps.virtual-server                = harbour-guests
 * </pre>
 *
 * Index 0 is {@code default}; the others follow in name order at start, so every RADIUS server with the same
 * configuration numbers them alike. A virtual server has UDP ports of its own; its NAS entries are reached over UDP on its
 * ports, and over RadSec, plain TCP (V5b), DTLS (V5c) and TACACS+ (V5d) on its own listeners if it has them. A
 * reload adds, removes and moves its UDP ports (V5a): a kept one keeps its index, a new one gets the next never
 * given; its other ports change with a restart, as the NAS entries using them do.
 */
public final class VirtualServers {

    /** The name of the virtual server of today's configuration. */
    public static final String DEFAULT = "default";

    /** At most this many, {@code default} included: a UDP route numbers its socket in 8 bits ({@link RadsecLink}). */
    static final int MAX = 256;

    private static final Pattern NAME = Pattern.compile("[a-z0-9][a-z0-9-]{0,30}");

    /**
     * One virtual server.
     *
     * @param index its number on this RADIUS server, 0 for {@code default}
     * @param ports what it listens on by {@link PortKind} (0: any free one, for tests); a kind it does not have is
     *     absent. Always {@link PortKind#ACCOUNTING}; {@link PortKind#AUTH} with authentication on. {@code default}'s
     *     other ports are the transports' own keys ({@code radsec.port}, ...), not here.
     * @param pools the size of its connection pools, one for each pool its ports take slots of (ADR 0074);
     *     {@code default}'s are the transports' own keys ({@code radsec.connections}, ...), not here
     * @param tls its own TLS settings, below {@code virtual-server.<name>.} ({@code radsec.certificate},
     *     {@code tacacs.tls.ca}, ...): a transport with none uses {@code default}'s certificate and CAs, one with a
     *     certificate uses only its own settings (ADR 0074). Compared by value, so a reload sees a change
     */
    public record VirtualServer(
            String name,
            int index,
            String host,
            java.util.Map<PortKind, Integer> ports,
            java.util.Map<ConnectionPool, Integer> pools,
            java.util.Map<String, String> tls) {

        public VirtualServer {
            tls = java.util.Collections.unmodifiableSortedMap(new java.util.TreeMap<>(tls));
            java.util.EnumMap<PortKind, Integer> copy = new java.util.EnumMap<>(PortKind.class);
            ports.forEach((k, v) -> {
                if (v != null && v >= 0) {
                    copy.put(k, v);
                }
            });
            ports = java.util.Collections.unmodifiableMap(copy); // in kind order, compared by content
            java.util.EnumMap<ConnectionPool, Integer> sized = new java.util.EnumMap<>(ConnectionPool.class);
            for (PortKind k : copy.keySet()) {
                ConnectionPool pool = ConnectionPool.of(k);
                if (pool != null && index > 0) {
                    sized.put(pool, pools.getOrDefault(pool, ConnectionPool.DEFAULT_SIZE));
                }
            }
            pools = java.util.Collections.unmodifiableMap(sized); // exactly the pools its ports use
        }

        /** With pools of the default size. */
        public VirtualServer(String name, int index, String host, java.util.Map<PortKind, Integer> ports) {
            this(name, index, host, ports, java.util.Map.of());
        }

        /** Using {@code default}'s certificates. */
        public VirtualServer(
                String name,
                int index,
                String host,
                java.util.Map<PortKind, Integer> ports,
                java.util.Map<ConnectionPool, Integer> pools) {
            this(name, index, host, ports, pools, java.util.Map.of());
        }

        /** Whether it has a certificate of its own for {@code family} ({@link #RADSEC_TLS}, {@link #TACACS_TLS}). */
        public boolean ownCertificate(String family) {
            return tls.containsKey(family + "certificate");
        }

        /** One on UDP ports only; {@code authPort} -1 when authentication is off. */
        public VirtualServer(String name, int index, String host, int accountingPort, int authPort) {
            this(name, index, host, java.util.Map.of(PortKind.ACCOUNTING, accountingPort, PortKind.AUTH, authPort));
        }

        /** Its port of {@code kind}; -1 when it has none. */
        public int port(PortKind kind) {
            return ports.getOrDefault(kind, -1);
        }

        public int accountingPort() {
            return port(PortKind.ACCOUNTING);
        }

        /** -1 when authentication is off. */
        public int authPort() {
            return port(PortKind.AUTH);
        }

        public int radsecPort() {
            return port(PortKind.RADSEC);
        }

        public int dtlsPort() {
            return port(PortKind.DTLS);
        }

        public int tcpAuthPort() {
            return port(PortKind.TCP_AUTH);
        }

        public int tcpAccountingPort() {
            return port(PortKind.TCP_ACCOUNTING);
        }

        public int tacacsTlsPort() {
            return port(PortKind.TACACS_TLS);
        }

        public int tacacsPlainPort() {
            return port(PortKind.TACACS_PLAIN);
        }

        /** Its ports that change with a restart only, by kind: set at start, with the NAS entries that use them. */
        public java.util.Map<PortKind, Integer> peerPorts() {
            java.util.EnumMap<PortKind, Integer> out = new java.util.EnumMap<>(PortKind.class);
            ports.forEach((k, v) -> {
                if (k.restartOnly()) {
                    out.put(k, v);
                }
            });
            return out;
        }

        /** The slots of its pool {@code pool}; 0 when it has no listener taking slots of that pool. */
        public int pool(ConnectionPool pool) {
            return pools.getOrDefault(pool, 0);
        }

        /** Whether it has RadSec, plain TCP, DTLS or TACACS+ listeners of its own. */
        public boolean streams() {
            return !peerPorts().isEmpty();
        }
    }

    private final List<VirtualServer> all;
    /** {@code virtual-server.<name>.api.token} by name (V4c): what reaches that virtual server only. */
    private final java.util.Map<String, String> apiTokens;

    /** One more than the highest index given since start (V5a): the length of arrays by virtual server. */
    private final int capacity;

    /** {@code server.exposed.ports} as {@code port/udp} and {@code port/tcp} (V5e); {@code null} when not set. */
    private java.util.Set<String> exposed;

    /**
     * What a virtual server's ports may use, as the servers run: authentication ({@code server.auth.enabled}), RadSec
     * ({@code radsec.enabled}), DTLS ({@code radsec.dtls.enabled}), plain TCP ({@code radius.tcp.enabled}) and
     * TACACS+ ({@code tacacs.enabled}). Each changes with a restart only, so a port of one that is off is refused until
     * then; a client asks first instead of finding out from a refusal.
     */
    record Transports(boolean auth, boolean radsec, boolean dtls, boolean tcp, boolean tacacs) {
        static final Transports NONE = new Transports(false, false, false, false, false);
    }

    private Transports transports = Transports.NONE;

    /** What a virtual server's ports may use on this server. */
    Transports transports() {
        return transports;
    }

    private VirtualServers(List<VirtualServer> all) {
        this(all, java.util.Map.of());
    }

    private VirtualServers(List<VirtualServer> all, java.util.Map<String, String> apiTokens) {
        this(all, apiTokens, all.stream().mapToInt(VirtualServer::index).max().orElse(0) + 1);
    }

    private VirtualServers(List<VirtualServer> all, java.util.Map<String, String> apiTokens, int capacity) {
        this.all = List.copyOf(all);
        this.apiTokens = java.util.Map.copyOf(apiTokens);
        this.capacity = capacity;
    }

    /** The virtual servers' own API tokens by name (ADR 0074, V4c). */
    public java.util.Map<String, String> apiTokens() {
        return apiTokens;
    }

    /** A virtual server's token before its rotation, still accepted until {@code until}. */
    public record PreviousToken(String token, java.time.Instant until) {}

    private java.util.Map<String, PreviousToken> previousApiTokens = java.util.Map.of();

    /**
     * {@code virtual-server.<name>.api.token.previous} with its {@code .previous.until} still ahead, by name: the token
     * a rotation replaced, accepted for its overlap.
     */
    public java.util.Map<String, PreviousToken> previousApiTokens() {
        return previousApiTokens;
    }

    /** Only {@code default}, on the given ports: a RADIUS server as before virtual servers. */
    public static VirtualServers only(String host, int accountingPort, int authPort) {
        return new VirtualServers(List.of(new VirtualServer(DEFAULT, 0, host, accountingPort, authPort)));
    }

    /**
     * The virtual servers of {@code config}; {@code default} on the given host and ports. Every mistake is a
     * {@link ConfigException} naming its key.
     */
    public static VirtualServers from(Config config, String host, int accountingPort, int authPort) {
        return from(config, host, accountingPort, authPort, null);
    }

    /**
     * As above after a reload (V5a): a virtual server {@code previous} had keeps its index, a new one gets the next
     * one never given, so arrays, routes and sockets by index stay right; a removed one's index is not given again
     * until a restart.
     */
    public static VirtualServers from(
            Config config, String host, int accountingPort, int authPort, VirtualServers previous) {
        java.util.Map<String, Integer> indexes = indexes(config, previous);
        List<VirtualServer> list = new ArrayList<>();
        list.add(new VirtualServer(DEFAULT, 0, host, accountingPort, authPort));
        List<Taken> used = new ArrayList<>(); // the UDP sockets so far
        use(used, host, accountingPort, "server.listen.port");
        if (authPort >= 0) {
            use(used, host, authPort, "server.auth.port");
        }
        if (config.bool("radsec.dtls.enabled", false)) {
            use(used, host, config.port("radsec.dtls.port", 2083), "radsec.dtls.port");
        }
        List<Taken> usedTcp = new ArrayList<>(); // the TCP listeners so far: RadSec and plain TCP share the space
        boolean radsec = config.bool("radsec.enabled", false);
        boolean tcp = config.bool("radius.tcp.enabled", false);
        if (radsec) {
            use(usedTcp, host, config.port("radsec.port", 2083), "radsec.port", "TCP");
        }
        if (tcp) {
            use(usedTcp, host, config.port("radius.tcp.auth.port", 1812), "radius.tcp.auth.port", "TCP");
            use(usedTcp, host, config.port("radius.tcp.acct.port", 1813), "radius.tcp.acct.port", "TCP");
        }
        boolean tacacs = config.bool("tacacs.enabled", false);
        // default's TACACS+ listeners open only for default's own devices (TacacsConfig)
        if (tacacs && config.namesWhere("nas", "tacacs").stream().anyMatch(n -> TacacsConfig.ofDefault(config, n))) {
            use(usedTcp, host, config.port("tacacs.tls.port", 300), "tacacs.tls.port", "TCP");
        }
        if (tacacs
                && config.names("nas").stream()
                        .anyMatch(n -> config.has("nas." + n + ".tacacs.key") && TacacsConfig.ofDefault(config, n))) {
            use(usedTcp, host, config.port("tacacs.plain.port", 49), "tacacs.plain.port", "TCP");
        }
        List<String> names = names(config);
        for (int i = 1; i < names.size(); i++) {
            String name = names.get(i);
            String prefix = "virtual-server." + name + ".";
            String ownHost = config.string(prefix + "listen.host", host).trim();
            // RADIUS over UDP is optional (ADR 0074, UDP off): without accounting.port it has no UDP sockets, and then
            // needs another transport its devices reach it on
            boolean udp = config.has(prefix + "accounting.port");
            if (!udp) {
                if (config.has(prefix + "auth.port")) {
                    throw new ConfigException(prefix + "auth.port: needs " + prefix + "accounting.port: RADIUS over"
                            + " UDP has both ports or neither");
                }
                if (java.util.stream.Stream.of(
                                "radsec.port", "dtls.port", "tcp.auth.port", "tacacs.tls.port", "tacacs.plain.port")
                        .noneMatch(k -> config.has(prefix + k))) {
                    throw new ConfigException(prefix + "accounting.port: required, a UDP port of its own, unless it"
                            + " has another transport (radsec.port, dtls.port, tcp.auth.port, tacacs.tls.port or"
                            + " tacacs.plain.port)");
                }
            }
            int accounting = -1;
            if (udp) {
                accounting = config.port(prefix + "accounting.port", 0);
                use(used, ownHost, accounting, prefix + "accounting.port");
            }
            int auth = -1;
            if (config.has(prefix + "auth.port")) {
                if (authPort < 0) {
                    throw new ConfigException(prefix + "auth.port: needs server.auth.enabled");
                }
                auth = config.port(prefix + "auth.port", 0);
                use(used, ownHost, auth, prefix + "auth.port");
            } else if (authPort >= 0 && udp) {
                throw new ConfigException(
                        prefix + "auth.port: required while server.auth.enabled, a UDP port of its own");
            }
            int radsecPort = -1;
            if (config.has(prefix + "radsec.port")) {
                if (!radsec) {
                    throw new ConfigException(
                            prefix + "radsec.port: needs radsec.enabled (its certificates are" + " radsec.*)");
                }
                radsecPort = config.port(prefix + "radsec.port", 0);
                use(usedTcp, ownHost, radsecPort, prefix + "radsec.port", "TCP");
            }
            int tcpAuth = -1;
            int tcpAccounting = -1;
            boolean hasTcpAuth = config.has(prefix + "tcp.auth.port");
            if (hasTcpAuth || config.has(prefix + "tcp.accounting.port")) {
                if (!tcp) {
                    throw new ConfigException(prefix + (hasTcpAuth ? "tcp.auth.port" : "tcp.accounting.port")
                            + ": needs radius.tcp.enabled");
                }
                if (!hasTcpAuth || !config.has(prefix + "tcp.accounting.port")) {
                    throw new ConfigException(prefix + (hasTcpAuth ? "tcp.accounting.port" : "tcp.auth.port")
                            + ": required with " + prefix + (hasTcpAuth ? "tcp.auth.port" : "tcp.accounting.port"));
                }
                tcpAuth = config.port(prefix + "tcp.auth.port", 0);
                use(usedTcp, ownHost, tcpAuth, prefix + "tcp.auth.port", "TCP");
                tcpAccounting = config.port(prefix + "tcp.accounting.port", 0);
                use(usedTcp, ownHost, tcpAccounting, prefix + "tcp.accounting.port", "TCP");
            }
            int dtlsPort = -1;
            if (config.has(prefix + "dtls.port")) {
                if (!config.bool("radsec.dtls.enabled", false)) {
                    throw new ConfigException(
                            prefix + "dtls.port: needs radsec.dtls.enabled (its certificates are" + " radsec.*)");
                }
                dtlsPort = config.port(prefix + "dtls.port", 0);
                use(used, ownHost, dtlsPort, prefix + "dtls.port"); // UDP, as its RADIUS ports
            }
            int tacacsTls = tacacsPort(config, tacacs, usedTcp, ownHost, prefix + "tacacs.tls.port");
            int tacacsPlain = tacacsPort(config, tacacs, usedTcp, ownHost, prefix + "tacacs.plain.port");
            if (tacacsTls >= 0
                    && config.string("tacacs.tls.ca", "").isBlank()
                    && !config.has(prefix + TACACS_TLS + "certificate")) {
                throw new ConfigException(prefix + "tacacs.tls.port: needs a certificate, its own (" + prefix
                        + "tacacs.tls.*) or default's (tacacs.tls.ca and the server certificate of tacacs.tls.*)");
            }
            java.util.EnumMap<PortKind, Integer> ports = new java.util.EnumMap<>(PortKind.class);
            ports.put(PortKind.ACCOUNTING, accounting);
            ports.put(PortKind.AUTH, auth);
            ports.put(PortKind.RADSEC, radsecPort);
            ports.put(PortKind.TCP_AUTH, tcpAuth);
            ports.put(PortKind.TCP_ACCOUNTING, tcpAccounting);
            ports.put(PortKind.DTLS, dtlsPort);
            ports.put(PortKind.TACACS_TLS, tacacsTls);
            ports.put(PortKind.TACACS_PLAIN, tacacsPlain);
            list.add(new VirtualServer(
                    name, indexes.get(name), ownHost, ports, pools(config, prefix, ports), tls(config, prefix, ports)));
        }
        java.util.Map<String, String> tokens = new java.util.LinkedHashMap<>();
        java.util.Map<String, PreviousToken> previousTokens = new java.util.LinkedHashMap<>();
        java.util.Map<String, String> holders = new java.util.HashMap<>();
        for (int i = 1; i < names.size(); i++) {
            String key = "virtual-server." + names.get(i) + ".api.token";
            String token = config.string(key, "").trim();
            if (token.isEmpty()) {
                continue;
            }
            if (token.length() < 16) {
                throw new ConfigException(key + ": at least 16 characters, use ${env:...}");
            }
            String other = holders.putIfAbsent(token, names.get(i));
            if (other != null) {
                throw new ConfigException(key + ": the same as virtual-server." + other + ".api.token; each virtual"
                        + " server's token must be its own");
            }
            tokens.put(names.get(i), token);
            String before = config.string(key + ".previous", "").trim();
            if (!before.isEmpty()) {
                java.time.Instant until;
                try {
                    until = java.time.Instant.parse(
                            config.string(key + ".previous.until", "").trim());
                } catch (java.time.format.DateTimeParseException e) {
                    throw new ConfigException(
                            key + ".previous.until: when the previous token stops, such as" + " 2027-01-15T10:00:00Z",
                            e);
                }
                if (until.isAfter(java.time.Instant.now())) {
                    previousTokens.put(names.get(i), new PreviousToken(before, until));
                }
            }
        }
        poolTables(config, radsec || tcp, config.bool("radsec.dtls.enabled", false), tacacs, list);
        int capacity = Math.max(
                previous == null ? 0 : previous.capacity,
                indexes.values().stream().mapToInt(Integer::intValue).max().orElse(0) + 1);
        VirtualServers servers = new VirtualServers(list, tokens, capacity);
        servers.previousApiTokens = java.util.Map.copyOf(previousTokens);
        servers.exposed = exposedPorts(config);
        servers.transports =
                new Transports(authPort >= 0, radsec, config.bool("radsec.dtls.enabled", false), tcp, tacacs);
        return servers;
    }

    /**
     * The sizes of a virtual server's own connection pools (ADR 0074): {@code <prefix><pool key>}, 256 when not set,
     * for each pool its ports take slots of; a size for a pool it has no listener of is refused.
     */
    private static java.util.Map<ConnectionPool, Integer> pools(
            Config config, String prefix, java.util.Map<PortKind, Integer> ports) {
        java.util.EnumMap<ConnectionPool, Integer> pools = new java.util.EnumMap<>(ConnectionPool.class);
        for (ConnectionPool pool : ConnectionPool.values()) {
            boolean used = ports.entrySet().stream()
                    .anyMatch(e -> e.getValue() != null && e.getValue() >= 0 && ConnectionPool.of(e.getKey()) == pool);
            if (used) {
                pools.put(pool, config.integer(prefix + pool.key, ConnectionPool.DEFAULT_SIZE, 1, pool.max));
            } else if (config.has(prefix + pool.key)) {
                throw new ConfigException(prefix + pool.key + ": no listener of its own uses this pool ("
                        + switch (pool) {
                            case STREAMS -> "radsec.port, tcp.auth.port, tcp.accounting.port";
                            case DTLS -> "dtls.port";
                            case TACACS -> "tacacs.tls.port, tacacs.plain.port";
                        }
                        + ")");
            }
        }
        return pools;
    }

    /** The TLS settings of RadSec and DTLS ({@code radsec.*}) and of TACACS+ over TLS. */
    static final String RADSEC_TLS = "radsec.";

    static final String TACACS_TLS = "tacacs.tls.";

    /** The TLS settings below a family's prefix a virtual server may have of its own. */
    private static final List<String> TLS_KEYS = List.of(
            "certificate",
            "key",
            "ca",
            "revocation",
            "crl",
            "ocsp.url",
            "ocsp.timeout",
            "revocation.soft.fail",
            "reload",
            "session.timeout",
            "versions");

    /**
     * A virtual server's own TLS settings (ADR 0074), as {@code radsec.certificate = ...}: a certificate needs its key
     * and CA, every other setting needs a certificate of its own (nothing mixes with {@code default}'s), and a family
     * needs a listener that uses it.
     */
    private static java.util.Map<String, String> tls(
            Config config, String prefix, java.util.Map<PortKind, Integer> ports) {
        java.util.Map<String, String> tls = new java.util.TreeMap<>();
        for (String family : List.of(RADSEC_TLS, TACACS_TLS)) {
            String first = null;
            for (String key : TLS_KEYS) {
                if (family.equals(TACACS_TLS) && key.equals("versions")) {
                    continue; // TACACS+ over TLS is TLS 1.3 only (RFC 9887)
                }
                if (config.has(prefix + family + key)) {
                    tls.put(family + key, config.string(prefix + family + key).trim());
                    first = first == null ? key : first;
                }
            }
            if (first == null) {
                continue;
            }
            String own = prefix + family;
            if (!tls.containsKey(family + "certificate")) {
                throw new ConfigException(own + first + ": needs " + own + "certificate; without one this virtual"
                        + " server uses default's certificate and settings");
            }
            for (String required : List.of("key", "ca")) {
                if (!tls.containsKey(family + required)) {
                    throw new ConfigException(own + required + ": required with " + own + "certificate: a virtual"
                            + " server with a certificate of its own takes no TLS setting from default's");
                }
            }
            boolean listens = family.equals(RADSEC_TLS)
                    ? used(ports, PortKind.RADSEC) || used(ports, PortKind.DTLS)
                    : used(ports, PortKind.TACACS_TLS);
            if (!listens) {
                throw new ConfigException(own + "certificate: no listener of its own uses it ("
                        + (family.equals(RADSEC_TLS) ? "radsec.port, dtls.port" : "tacacs.tls.port") + ")");
            }
        }
        return tls;
    }

    private static boolean used(java.util.Map<PortKind, Integer> ports, PortKind kind) {
        Integer port = ports.get(kind);
        return port != null && port >= 0;
    }

    /**
     * The pools of each kind, {@code default}'s and every virtual server's, together fit their table of
     * {@link ConnectionPool#TABLE} slots (ADR 0074, S2): each pool is then guaranteed, and a reload that would make
     * them more is refused.
     */
    private static void poolTables(
            Config config, boolean streams, boolean dtls, boolean tacacs, List<VirtualServer> list) {
        for (ConnectionPool pool : ConnectionPool.values()) {
            boolean on = switch (pool) {
                case STREAMS -> streams;
                case DTLS -> dtls;
                case TACACS -> tacacs;
            };
            if (!on) {
                continue;
            }
            long total = config.integer(pool.defaultKey, ConnectionPool.DEFAULT_SIZE, 1, pool.max);
            for (VirtualServer v : list) {
                total += v.pool(pool);
            }
            if (total > pool.max) {
                String what = switch (pool) {
                    case STREAMS -> "RadSec and TCP connections";
                    case DTLS -> "DTLS associations";
                    case TACACS -> "TACACS+ connections";
                };
                throw new ConfigException(pool.defaultKey + ": with every virtual-server.<name>." + pool.key + " "
                        + total + " " + what + ", more than " + pool.max + " at once");
            }
        }
    }

    /**
     * {@code server.exposed.ports}: the container ports the Kubernetes Service carries, as the Helm chart writes them
     * ({@code 1812/udp, 2083/tcp}); {@code null} when not set, and nothing is said about exposure.
     */
    static java.util.Set<String> exposedPorts(Config config) {
        if (!config.has("server.exposed.ports")) {
            return null;
        }
        java.util.Set<String> ports = new java.util.TreeSet<>();
        for (String item : config.list("server.exposed.ports", List.of())) {
            String p = item.trim().toLowerCase(java.util.Locale.ROOT);
            java.util.regex.Matcher m = Pattern.compile("(\\d{1,5})/(udp|tcp)").matcher(p);
            if (!m.matches() || Integer.parseInt(m.group(1)) < 1 || Integer.parseInt(m.group(1)) > 65_535) {
                throw new ConfigException("server.exposed.ports: " + item.trim() + " is not a port/udp or port/tcp,"
                        + " e.g. 1812/udp, 2083/tcp");
            }
            ports.add(Integer.parseInt(m.group(1)) + "/" + m.group(2));
        }
        return java.util.Set.copyOf(ports);
    }

    /**
     * Whether a listening port is in {@code server.exposed.ports} (V5e): {@code null} when that is not set, or the port
     * is not bound.
     */
    public Boolean exposed(int port, boolean tcp) {
        return exposed == null || port <= 0 ? null : exposed.contains(port + (tcp ? "/tcp" : "/udp"));
    }

    /**
     * The index of every virtual server of {@code config}: {@code default} 0, one {@code previous} had its own, a new
     * one the next one never given (in name order: every RADIUS server with the same history numbers alike).
     */
    static java.util.Map<String, Integer> indexes(Config config, VirtualServers previous) {
        List<String> names = names(config);
        java.util.Map<String, Integer> indexes = new java.util.LinkedHashMap<>();
        int next = previous == null ? 1 : previous.capacity;
        for (String name : names) {
            VirtualServer known = previous == null ? null : previous.named(name);
            if (name.equals(DEFAULT)) {
                indexes.put(name, 0);
            } else if (known != null) {
                indexes.put(name, known.index());
            } else {
                indexes.put(name, next++);
            }
        }
        if (next > MAX) {
            throw new ConfigException("virtual-server: more than " + (MAX - 1) + " virtual servers added since the"
                    + " RADIUS server started; restart it");
        }
        return indexes;
    }

    /**
     * {@code default} and the names of {@code virtual-server.<name>.*} in name order: their indexes. The same for
     * the NAS entries ({@link NasConfig}) and the sockets.
     */
    static List<String> names(Config config) {
        TreeSet<String> names = new TreeSet<>();
        for (String name : config.names("virtual-server")) {
            if (name.equals(DEFAULT)) {
                throw new ConfigException("virtual-server.default: default is configured by the server.*, nas.* and"
                        + " auth.* keys as before; name another one");
            }
            if (!NAME.matcher(name).matches()) {
                throw new ConfigException("virtual-server." + name + ": a name is lower-case letters, digits and -,"
                        + " starting with a letter or digit, at most 31 characters");
            }
            names.add(name);
        }
        List<String> list = new ArrayList<>();
        list.add(DEFAULT);
        list.addAll(names);
        if (list.size() > MAX) {
            throw new ConfigException("virtual-server: at most " + (MAX - 1) + " besides default");
        }
        return list;
    }

    /** A virtual server's TACACS+ port of {@code key} (V5d); -1 when not set. */
    private static int tacacsPort(Config config, boolean tacacs, List<Taken> usedTcp, String host, String key) {
        if (!config.has(key)) {
            return -1;
        }
        if (!tacacs) {
            throw new ConfigException(key + ": needs tacacs.enabled");
        }
        int port = config.port(key, 0);
        use(usedTcp, host, port, key, "TCP");
        return port;
    }

    /** A UDP socket taken by a key, to refuse a second one on the same port and address. */
    private record Taken(String host, int port, String key) {}

    private static void use(List<Taken> used, String host, int port, String key) {
        use(used, host, port, key, "UDP");
    }

    private static void use(List<Taken> used, String host, int port, String key, String protocol) {
        if (port == 0) {
            return; // any free port (tests): never the same twice
        }
        for (Taken t : used) {
            if (t.port() == port && (t.host().equals(host) || wildcard(t.host()) || wildcard(host))) {
                throw new ConfigException(key + ": " + protocol + " port " + port + " is already taken by " + t.key());
            }
        }
        used.add(new Taken(host, port, key));
    }

    private static boolean wildcard(String host) {
        return host.equals("0.0.0.0") || host.equals("::");
    }

    public List<VirtualServer> all() {
        return all;
    }

    /** The length of arrays by virtual server index: one more than the highest index given since start. */
    public int size() {
        return capacity;
    }

    /** The virtual server with index {@code index}; {@code null} for an index a reload removed. */
    public VirtualServer get(int index) {
        return byIndex(index);
    }

    /** The virtual server with index {@code index}, or {@code null} (none, or one a reload removed). */
    public VirtualServer byIndex(int index) {
        for (VirtualServer v : all) {
            if (v.index() == index) {
                return v;
            }
        }
        return null;
    }

    /** The virtual server called {@code name}, or {@code null}. */
    public VirtualServer named(String name) {
        for (VirtualServer v : all) {
            if (v.name().equals(name)) {
                return v;
            }
        }
        return null;
    }

    /** Whether this RADIUS server has virtual servers besides {@code default}. */
    public boolean any() {
        return all.size() > 1;
    }
}

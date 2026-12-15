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
 * Index 0 is {@code default}; the others follow in name order, so every RADIUS server with the same configuration
 * numbers them alike. In V1 a virtual server has UDP ports only; its NAS entries are reached over UDP on its ports,
 * RadSec, DTLS, TCP and TACACS+ stay with {@code default}. Changing them needs a restart.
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
     * @param accountingPort its UDP accounting port (0: any free one, for tests)
     * @param authPort its UDP authentication port, -1 when authentication is off
     */
    public record VirtualServer(String name, int index, String host, int accountingPort, int authPort) {}

    private final List<VirtualServer> all;

    private VirtualServers(List<VirtualServer> all) {
        this.all = List.copyOf(all);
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
        List<String> names = names(config);
        for (int i = 1; i < names.size(); i++) {
            String name = names.get(i);
            String prefix = "virtual-server." + name + ".";
            String ownHost = config.string(prefix + "listen.host", host).trim();
            if (!config.has(prefix + "accounting.port")) {
                throw new ConfigException(prefix + "accounting.port: required, a UDP port of its own");
            }
            int accounting = config.port(prefix + "accounting.port", 0);
            use(used, ownHost, accounting, prefix + "accounting.port");
            int auth = -1;
            if (config.has(prefix + "auth.port")) {
                if (authPort < 0) {
                    throw new ConfigException(prefix + "auth.port: needs server.auth.enabled");
                }
                auth = config.port(prefix + "auth.port", 0);
                use(used, ownHost, auth, prefix + "auth.port");
            } else if (authPort >= 0) {
                throw new ConfigException(
                        prefix + "auth.port: required while server.auth.enabled, a UDP port of its own");
            }
            list.add(new VirtualServer(name, i, ownHost, accounting, auth));
        }
        return new VirtualServers(list);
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

    /** A UDP socket taken by a key, to refuse a second one on the same port and address. */
    private record Taken(String host, int port, String key) {}

    private static void use(List<Taken> used, String host, int port, String key) {
        if (port == 0) {
            return; // any free port (tests): never the same twice
        }
        for (Taken t : used) {
            if (t.port() == port && (t.host().equals(host) || wildcard(t.host()) || wildcard(host))) {
                throw new ConfigException(key + ": UDP port " + port + " is already taken by " + t.key());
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

    public int size() {
        return all.size();
    }

    public VirtualServer get(int index) {
        return all.get(index);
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

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.ConfigException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The NAS entries reached over RadSec, DTLS and plain TCP (ADR 0074, S4): one table by index, which a request and a
 * connection carry, with each transport's entries by name. An entry allowed on two transports has an index on each,
 * with that transport's secret.
 *
 * <p>Immutable: a reload builds the next ({@link #of} with the current one) and publishes it. Indexes stay: an entry
 * keeps its index on a transport for as long as the process runs, a new one gets the next never given, and a removed
 * one's is not given again, so a request or reply under way never reaches another entry. {@link #MAX} indexes since
 * start are enough for many reloads; a reload that needs more is refused until a restart.
 */
final class StreamClients {

    /** The most indexes given since start, removed ones included: the size of the arrays that count by index. */
    static final int MAX = 0xFFFF;

    static final StreamClients NONE = new StreamClients(
            new NasClient[0],
            new int[0],
            new String[0],
            Map.of(),
            Map.of(),
            Map.of(),
            Map.of(),
            Map.of(),
            Map.of(),
            null,
            null);

    /** The entries by index; {@code null} for an index a reload removed. */
    final NasClient[] clients;

    private final int[] virtualServerOf;
    /** Each index's transport and entry name, {@code radsec:venue}, to keep indexes across reloads. */
    private final String[] keys;

    private final Map<String, Integer> radsec;
    private final Map<String, Integer> dtls;
    private final Map<String, Integer> tcp;
    private final Map<String, RadsecConfig.Client> radsecClients;
    private final Map<String, RadsecConfig.Client> dtlsClients;
    private final Map<String, Integer> byKey;
    private final PeerSlots.CertificateOnly radsecByCertificate;
    private final PeerSlots.CertificateOnly dtlsByCertificate;

    private StreamClients(
            NasClient[] clients,
            int[] virtualServerOf,
            String[] keys,
            Map<String, Integer> radsec,
            Map<String, Integer> dtls,
            Map<String, Integer> tcp,
            Map<String, RadsecConfig.Client> radsecClients,
            Map<String, RadsecConfig.Client> dtlsClients,
            Map<String, Integer> byKey,
            PeerSlots.CertificateOnly radsecByCertificate,
            PeerSlots.CertificateOnly dtlsByCertificate) {
        this.clients = clients;
        this.virtualServerOf = virtualServerOf;
        this.keys = keys;
        this.radsec = radsec;
        this.dtls = dtls;
        this.tcp = tcp;
        this.radsecClients = radsecClients;
        this.dtlsClients = dtlsClients;
        this.byKey = byKey;
        this.radsecByCertificate =
                radsecByCertificate != null ? radsecByCertificate : new PeerSlots.CertificateOnly(Map.of());
        this.dtlsByCertificate =
                dtlsByCertificate != null ? dtlsByCertificate : new PeerSlots.CertificateOnly(Map.of());
    }

    /**
     * The table of {@code registry}'s entries allowed on each transport, keeping {@code previous}'s indexes.
     *
     * @param radsecAllowed the entries allowed over RadSec with their RadSec secret and identity
     * @param dtlsAllowed the same over DTLS
     * @param tcpAllowed the entries allowed over plain TCP, which use their UDP secret
     * @param previous the table in use; {@link #NONE} at start
     */
    static StreamClients of(
            NasRegistry registry,
            Map<String, RadsecConfig.Client> radsecAllowed,
            Map<String, RadsecConfig.Client> dtlsAllowed,
            Set<String> tcpAllowed,
            StreamClients previous) {
        Map<String, NasClient> byName = new HashMap<>();
        registry.clients().forEach(c -> byName.put(c.name(), c));
        Map<String, NasClient> wanted = new TreeMap<>(); // radsec:venue → the entry with that transport's secret
        add(wanted, byName, radsecAllowed, "radsec");
        add(wanted, byName, dtlsAllowed, "dtls");
        Map<String, RadsecConfig.Client> plain = new TreeMap<>();
        for (String name : new TreeSet<>(tcpAllowed)) {
            NasClient n = byName.get(name);
            if (n != null) {
                plain.put(name, new RadsecConfig.Client(n.secret(), null)); // the UDP secret
            }
        }
        add(wanted, byName, plain, "tcp");

        int size = previous.clients.length;
        for (String key : wanted.keySet()) {
            if (!previous.byKey.containsKey(key)) {
                size++;
            }
        }
        if (size > MAX) {
            throw new ConfigException("nas: more than " + MAX + " RadSec, DTLS and TCP entries given an index since"
                    + " start, removed ones included; restart the RADIUS server to number them again");
        }
        NasClient[] clients = new NasClient[size];
        int[] virtualServerOf = new int[size];
        String[] keys = Arrays.copyOf(previous.keys, size);
        Map<String, Integer> byKey = new HashMap<>(previous.byKey); // removed ones too: never given again
        int next = previous.clients.length;
        Map<String, Integer> radsec = new TreeMap<>();
        Map<String, Integer> dtls = new TreeMap<>();
        Map<String, Integer> tcp = new TreeMap<>();
        for (Map.Entry<String, NasClient> e : wanted.entrySet()) {
            Integer index = byKey.get(e.getKey());
            if (index == null) {
                index = next++;
                byKey.put(e.getKey(), index);
                keys[index] = e.getKey();
            }
            clients[index] = e.getValue();
            virtualServerOf[index] = registry.virtualServerOf(e.getValue());
            String transport = e.getKey().substring(0, e.getKey().indexOf(':'));
            String name = e.getKey().substring(transport.length() + 1);
            (switch (transport) {
                        case "radsec" -> radsec;
                        case "dtls" -> dtls;
                        default -> tcp;
                    })
                    .put(name, index);
        }
        return new StreamClients(
                clients,
                virtualServerOf,
                keys,
                Map.copyOf(radsec),
                Map.copyOf(dtls),
                Map.copyOf(tcp),
                Map.copyOf(radsecAllowed),
                Map.copyOf(dtlsAllowed),
                Map.copyOf(byKey),
                PeerSlots.certificateOnly(registry, radsecAllowed),
                PeerSlots.certificateOnly(registry, dtlsAllowed));
    }

    private static void add(
            Map<String, NasClient> wanted,
            Map<String, NasClient> byName,
            Map<String, RadsecConfig.Client> allowed,
            String transport) {
        for (Map.Entry<String, RadsecConfig.Client> e : new TreeMap<>(allowed).entrySet()) {
            NasClient n = byName.get(e.getKey());
            if (n == null) {
                throw new ConfigException("nas." + e.getKey() + "." + transport + ": no such NAS entry");
            }
            byte[] secret = e.getValue().secret();
            // plain TCP has the UDP secret: the entry itself, so a previous secret's overlap holds there too (V2c)
            wanted.put(transport + ":" + e.getKey(), Arrays.equals(n.secret(), secret) ? n : n.withSecret(secret));
        }
    }

    /**
     * The indexes whose open connections and associations must close now that this table replaces
     * {@code previous}: an entry removed, moved to another virtual server, or matched differently (its addresses or
     * its client certificate's identity). An entry whose secret alone changed keeps its connections.
     */
    Set<Integer> closing(StreamClients previous) {
        Set<Integer> closing = new TreeSet<>();
        for (int i = 0; i < previous.clients.length; i++) {
            NasClient was = previous.clients[i];
            if (was == null) {
                continue;
            }
            NasClient now = i < clients.length ? clients[i] : null;
            if (now == null
                    || virtualServerOf[i] != previous.virtualServerOf[i]
                    || !sameAddresses(was, now)
                    || !Objects.equals(identity(previous, i), identity(this, i))) {
                closing.add(i);
            }
        }
        return closing;
    }

    private static boolean sameAddresses(NasClient a, NasClient b) {
        return a.network() == b.network()
                && a.prefixLength() == b.prefixLength()
                && Arrays.equals(a.network6(), b.network6());
    }

    /** The client certificate identity index {@code i} needs, {@code null} for any or none. */
    private static String identity(StreamClients t, int i) {
        String key = t.keys[i];
        String name = key.substring(key.indexOf(':') + 1);
        RadsecConfig.Client c = key.startsWith("radsec:")
                ? t.radsecClients.get(name)
                : key.startsWith("dtls:") ? t.dtlsClients.get(name) : null;
        return c == null ? null : c.identity();
    }

    /** The entries allowed over RadSec by name and their index. */
    Map<String, Integer> radsec() {
        return radsec;
    }

    Map<String, Integer> dtls() {
        return dtls;
    }

    Map<String, Integer> tcp() {
        return tcp;
    }

    /** The RadSec entries' secret and identity, by name. */
    Map<String, RadsecConfig.Client> radsecClients() {
        return radsecClients;
    }

    Map<String, RadsecConfig.Client> dtlsClients() {
        return dtlsClients;
    }

    /** The RadSec entries found by certificate alone, by virtual server. */
    PeerSlots.CertificateOnly radsecByCertificate() {
        return radsecByCertificate;
    }

    PeerSlots.CertificateOnly dtlsByCertificate() {
        return dtlsByCertificate;
    }

    /** Every entry name reached over any of the three. */
    List<String> names() {
        Set<String> names = new TreeSet<>(radsec.keySet());
        names.addAll(dtls.keySet());
        names.addAll(tcp.keySet());
        return new ArrayList<>(names);
    }
}

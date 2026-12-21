/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.ConfigException;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * The TACACS+ devices (ADR 0070, ADR 0074 S4b): the NAS entries with {@code nas.<name>.tacacs} or a key, by index —
 * the index a connection, a login on its way to the workers and an authorization request carry — with their settings,
 * their NAS entry and id, and those allowed over TLS and plain by name.
 *
 * <p>Immutable: a reload builds the next ({@link #of} with the current one) and publishes it. A device keeps its index
 * for as long as the process runs, a new one gets the next never given, and a removed one's is not given again, so a
 * login or record under way never reaches another device. {@link #MAX} indexes since start; a reload that needs more
 * is refused until a restart.
 */
final class TacacsDevices {

    /** The most indexes given since start, removed ones included: the size of the arrays that count by index. */
    static final int MAX = StableIndexes.MAX;

    static final TacacsDevices NONE = new TacacsDevices(
            new String[0],
            new TacacsConfig.Device[0],
            new NasClient[0],
            new int[0],
            new int[0],
            Map.of(),
            Map.of(),
            StableIndexes.NONE,
            new PeerSlots.CertificateOnly(Map.of()));

    /**
     * Which publication of the table this is, set by the agent before a reload puts it in use (0: the one at
     * start). A connection keeps the serial of the table it was bound with, so a reload closes those bound before
     * it and none it was bound with itself.
     */
    volatile long serial;

    private final String[] names;
    private final TacacsConfig.Device[] devices;
    /** Each device's NAS entry, which the workers decide its logins with; {@code null} at a removed index. */
    final NasClient[] clients;

    private final int[] nasIds;
    private final int[] virtualServerOf;
    private final Map<String, Integer> tls;
    private final Map<String, Integer> plain;
    /** Every name ever given an index, removed ones too: never given another. */
    private final StableIndexes indexes;

    private final PeerSlots.CertificateOnly byCertificate;

    private TacacsDevices(
            String[] names,
            TacacsConfig.Device[] devices,
            NasClient[] clients,
            int[] nasIds,
            int[] virtualServerOf,
            Map<String, Integer> tls,
            Map<String, Integer> plain,
            StableIndexes indexes,
            PeerSlots.CertificateOnly byCertificate) {
        this.names = names;
        this.devices = devices;
        this.clients = clients;
        this.nasIds = nasIds;
        this.virtualServerOf = virtualServerOf;
        this.tls = tls;
        this.plain = plain;
        this.indexes = indexes;
        this.byCertificate = byCertificate;
    }

    /**
     * The devices {@code configured} names, as entries of {@code registry}, keeping {@code previous}'s indexes.
     *
     * @param previous the devices in use; {@link #NONE} at start
     */
    static TacacsDevices of(NasRegistry registry, Map<String, TacacsConfig.Device> configured, TacacsDevices previous) {
        Map<String, NasClient> entries = new HashMap<>();
        registry.clients().forEach(c -> entries.put(c.name(), c));
        for (String name : new TreeMap<>(configured).keySet()) { // before any index is given
            if (!entries.containsKey(name)) {
                throw new ConfigException("nas." + name + ".tacacs: no such NAS entry");
            }
        }
        StableIndexes indexes = StableIndexes.of(configured.keySet(), previous.indexes, "TACACS+ devices");
        int size = indexes.size();
        String[] names = new String[size];
        TacacsConfig.Device[] devices = new TacacsConfig.Device[size];
        NasClient[] clients = new NasClient[size];
        int[] nasIds = new int[size];
        int[] virtualServerOf = new int[size];
        Map<String, Integer> tls = new TreeMap<>();
        Map<String, Integer> plain = new TreeMap<>();
        for (Map.Entry<String, TacacsConfig.Device> e : new TreeMap<>(configured).entrySet()) {
            NasClient nas = entries.get(e.getKey());
            int index = indexes.index(e.getKey());
            names[index] = e.getKey();
            devices[index] = e.getValue();
            clients[index] = nas;
            nasIds[index] = nas.id();
            virtualServerOf[index] = registry.virtualServerOf(nas);
            if (e.getValue().tls()) {
                tls.put(e.getKey(), index);
            }
            if (e.getValue().key() != null) {
                plain.put(e.getKey(), index);
            }
        }
        return new TacacsDevices(
                names,
                devices,
                clients,
                nasIds,
                virtualServerOf,
                Map.copyOf(tls),
                Map.copyOf(plain),
                indexes,
                PeerSlots.certificateOnly(registry, tls));
    }

    /**
     * The indexes whose open connections must close now that these devices replace {@code previous}: a device
     * removed, moved to another virtual server, matched differently (its addresses) or with other settings (TLS, its
     * certificate's identity, its key: an open plain connection would go on with a key its device no longer uses).
     */
    Set<Integer> closing(TacacsDevices previous) {
        Set<Integer> closing = new TreeSet<>();
        for (int i = 0; i < previous.names.length; i++) {
            if (previous.names[i] == null) {
                continue;
            }
            NasClient was = previous.clients[i];
            NasClient now = i < clients.length ? clients[i] : null;
            if (StableIndexes.movedOrGone(was, previous.virtualServerOf[i], now, now == null ? -1 : virtualServerOf[i])
                    || !Objects.equals(devices[i], previous.devices[i])) {
                closing.add(i);
            }
        }
        return closing;
    }

    /** Device {@code index}'s name; {@code null} for an index a reload removed. */
    String name(int index) {
        return index >= 0 && index < names.length ? names[index] : null;
    }

    /** Device {@code index}'s virtual server, by index; 0 ({@code default}) for a removed index. */
    int virtualServerOf(int index) {
        return index >= 0 && index < virtualServerOf.length ? virtualServerOf[index] : 0;
    }

    /** Device {@code index}'s settings; {@code null} for a removed index. */
    TacacsConfig.Device device(int index) {
        return index >= 0 && index < devices.length ? devices[index] : null;
    }

    /** Device {@code index}'s NAS entry id, as its accounting records carry it. */
    int nasId(int index) {
        return index >= 0 && index < nasIds.length ? nasIds[index] : 0;
    }

    /** The devices allowed over TLS by name and their index. */
    Map<String, Integer> tls() {
        return tls;
    }

    /** The devices with a key for plain TACACS+ by name and their index. */
    Map<String, Integer> plain() {
        return plain;
    }

    /** The TLS devices found by certificate alone, by virtual server. */
    PeerSlots.CertificateOnly byCertificate() {
        return byCertificate;
    }

    /** As many indexes as given since start: the arrays' length. */
    int size() {
        return names.length;
    }
}

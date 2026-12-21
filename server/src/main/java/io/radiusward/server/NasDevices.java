/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicIntegerArray;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicLongArray;

/**
 * The devices seen behind each NAS entry that tells them apart by the MAC in Called-Station-Id (ADR 0077): a catch-all
 * behind NAT, a file entry with {@code identity = called-station-id}. Per device, since this server first saw it: the
 * first and last request, where the last came from, Access-Requests, accounting requests, accepted, rejected, and which
 * secret its last request verified with (the current one or, during a rotation, the previous).
 *
 * <p>Only requests that verified are counted, so a sender inside the entry's range without its secret cannot fill the
 * table. On the hot path nothing is allocated once an entry has its table (allocated at its first device): each
 * table is an open-addressing set of MACs (as a {@code long}) in atomic arrays, written by the receiving threads and
 * the access workers at once without locks; it lists at most {@link #max()} devices, more are counted, not listed.
 */
final class NasDevices {

    /** How many devices each entry's table lists by default ({@code server.nas.devices.max}). */
    static final int DEFAULT_MAX = 4096;

    /** The secret a device's last request verified with. */
    static final int CURRENT = 1;

    static final int PREVIOUS = 2;

    /** One entry's devices. */
    static final class Table {
        final int max;
        final int mask;
        final AtomicLongArray keys; // the MAC + 1; 0 is a free slot
        final AtomicLongArray access;
        final AtomicLongArray accounting;
        final AtomicLongArray accepted;
        final AtomicLongArray rejected;
        final AtomicLongArray refused;
        final AtomicLongArray first;
        final AtomicLongArray last;
        final AtomicIntegerArray address; // IPv4 of the last request, 0 when not known
        final AtomicIntegerArray secret;
        final AtomicInteger size = new AtomicInteger();
        final AtomicLong notListed = new AtomicLong();

        Table(int max) {
            this.max = max;
            int slots = Integer.highestOneBit(Math.max(1, max) * 2 - 1) << 1; // a power of two, at least twice max
            this.mask = slots - 1;
            keys = new AtomicLongArray(slots);
            access = new AtomicLongArray(slots);
            accounting = new AtomicLongArray(slots);
            accepted = new AtomicLongArray(slots);
            rejected = new AtomicLongArray(slots);
            refused = new AtomicLongArray(slots);
            first = new AtomicLongArray(slots);
            last = new AtomicLongArray(slots);
            address = new AtomicIntegerArray(slots);
            secret = new AtomicIntegerArray(slots);
        }

        /** The slot of {@code mac}, -1 if it is not listed. */
        int find(long mac) {
            long key = mac + 1;
            for (int i = (int) mix(key) & mask, probes = 0; probes <= mask; i = (i + 1) & mask, probes++) {
                long k = keys.get(i);
                if (k == key) {
                    return i;
                }
                if (k == 0) {
                    return -1;
                }
            }
            return -1;
        }

        /** The slot of {@code mac}, taken now if it is new; -1 when the table lists {@link #max} devices already. */
        int slot(long mac, long nowMillis) {
            long key = mac + 1;
            for (int i = (int) mix(key) & mask, probes = 0; probes <= mask; i = (i + 1) & mask, probes++) {
                long k = keys.get(i);
                if (k == key) {
                    return i;
                }
                if (k == 0) {
                    if (size.get() >= max) {
                        notListed.incrementAndGet();
                        return -1;
                    }
                    if (keys.compareAndSet(i, 0, key)) {
                        size.incrementAndGet();
                        first.set(i, nowMillis);
                        return i;
                    }
                    if (keys.get(i) == key) {
                        return i; // another thread took it for the same device
                    }
                }
            }
            notListed.incrementAndGet();
            return -1;
        }
    }

    /** One device as one server counted it, as kept in the configuration database ({@code nas_device_activity}). */
    record Row(
            int serverId,
            String nas,
            String mac,
            Instant firstSeen,
            Instant lastSeen,
            String lastFrom,
            long access,
            long accounting,
            long accepted,
            long rejected,
            long refused,
            String secret) {}

    /** One device over every server: counts added up, the first and last request the earliest and latest of any. */
    record Device(
            String mac,
            Instant firstSeen,
            Instant lastSeen,
            String lastFrom,
            long access,
            long accounting,
            long accepted,
            long rejected,
            long refused,
            String secret) {}

    /** A device registered or blocked behind an entry, as kept in the configuration database ({@code nas_device}). */
    record Registration(String nas, String mac, String name, String state, Instant changedAt, String changedBy) {

        static final String REGISTERED = "registered";
        static final String BLOCKED = "blocked";
    }

    /**
     * One entry's registered and blocked MACs, sorted, for a binary search on the hot path. A class, not a record: it
     * holds arrays and is never compared, so it has no equals of its own.
     */
    private static final class Lists {
        final long[] registered;
        final long[] blocked;

        Lists(long[] registered, long[] blocked) {
            this.registered = registered;
            this.blocked = blocked;
        }
    }

    /** The registrations by entry name: replaced whole when the database's change, never changed after. */
    private volatile Map<String, Lists> lists = Map.of();

    private volatile List<Registration> registrations = List.of();

    private final ConcurrentHashMap<String, Table> byName = new ConcurrentHashMap<>();
    private volatile int max = DEFAULT_MAX;

    /** What this server counted before it last started, by entry and MAC: added on top. */
    private volatile Map<String, Row> before = Map.of();

    private final Map<String, Row> written = new HashMap<>();

    /** {@code server.nas.devices.max}: from 0 (none listed) to 65536, {@link #DEFAULT_MAX} when not set. */
    static int maxOf(io.radiusward.common.config.Config config) {
        return config.integer("server.nas.devices.max", DEFAULT_MAX, 0, 65_536);
    }

    /** Lists at most {@code max} devices per entry; 0 lists none. Applies to tables made from now on. */
    void max(int max) {
        this.max = max;
    }

    int max() {
        return max;
    }

    private Table of(NasClient nas) {
        Table t = byName.get(nas.name());
        return t != null ? t : byName.computeIfAbsent(nas.name(), n -> new Table(max)); // once per entry
    }

    /**
     * A verified request of entry {@code nas} from the device with {@code mac} (-1: none in the request, not counted):
     * an Access-Request, or accounting; {@code previous} when it verified with the entry's previous secret.
     */
    void request(NasClient nas, long mac, InetAddress from, boolean accounting, boolean previous, long nowMillis) {
        if (mac < 0 || max == 0) {
            return;
        }
        Table t = of(nas);
        int i = t.slot(mac, nowMillis);
        if (i < 0) {
            return;
        }
        (accounting ? t.accounting : t.access).incrementAndGet(i);
        t.last.set(i, nowMillis);
        t.secret.set(i, previous ? PREVIOUS : CURRENT);
        if (from instanceof Inet4Address) {
            t.address.set(i, from.hashCode()); // the address as an int, without allocating
        }
    }

    /** The Access-Request of device {@code mac} behind {@code nas} decided: accepted or rejected. */
    void decided(NasClient nas, long mac, int code) {
        if (mac < 0) {
            return;
        }
        Table t = byName.get(nas.name());
        int i = t == null ? -1 : t.find(mac);
        if (i < 0) {
            return;
        }
        if (code == AccessHandler.ACCEPT) {
            t.accepted.incrementAndGet(i);
        } else if (code == AccessHandler.REJECT) {
            t.rejected.incrementAndGet(i);
        }
    }

    /**
     * Whether a verified request of device {@code mac} behind {@code nas} is refused (ADR 0077, D2): its MAC is
     * blocked, or the entry refuses devices it has not registered ({@code refuseUnknown}). A request without a MAC
     * ({@code mac < 0}, often an Interim or Stop) is not refused: the entry's secret verified it. Allocation-free.
     */
    boolean refuses(NasClient nas, long mac, boolean refuseUnknown) {
        if (mac < 0) {
            return false;
        }
        Lists l = lists.get(nas.name());
        if (l == null) {
            return refuseUnknown;
        }
        return java.util.Arrays.binarySearch(l.blocked, mac) >= 0
                || (refuseUnknown && java.util.Arrays.binarySearch(l.registered, mac) < 0);
    }

    /** A request of listed device {@code mac} behind {@code nas} was refused: counted with it. */
    void refused(NasClient nas, long mac) {
        Table t = byName.get(nas.name());
        int i = t == null || mac < 0 ? -1 : t.find(mac);
        if (i >= 0) {
            t.refused.incrementAndGet(i);
        }
    }

    /** The registered and blocked devices now, as last read from the configuration database. */
    List<Registration> registrations() {
        return registrations;
    }

    /** Takes the registrations read from the configuration database; returns whether they changed. */
    boolean registrations(List<Registration> rows) {
        if (rows.equals(registrations)) {
            return false;
        }
        Map<String, List<Long>> registered = new HashMap<>();
        Map<String, List<Long>> blocked = new HashMap<>();
        for (Registration r : rows) {
            long mac = Long.parseLong(r.mac(), 16);
            (Registration.BLOCKED.equals(r.state()) ? blocked : registered)
                    .computeIfAbsent(r.nas(), n -> new ArrayList<>())
                    .add(mac);
        }
        Map<String, Lists> built = new HashMap<>();
        java.util.Set<String> names = new java.util.HashSet<>(registered.keySet());
        names.addAll(blocked.keySet());
        for (String n : names) {
            built.put(n, new Lists(sorted(registered.get(n)), sorted(blocked.get(n))));
        }
        lists = Map.copyOf(built);
        registrations = List.copyOf(rows);
        return true;
    }

    private static long[] sorted(List<Long> macs) {
        long[] out = macs == null
                ? new long[0]
                : macs.stream().mapToLong(Long::longValue).toArray();
        java.util.Arrays.sort(out);
        return out;
    }

    /** Devices of entry {@code name} seen but not listed, its table being full (since this server started). */
    long notListed(String name) {
        Table t = byName.get(name);
        return t == null ? 0 : t.notListed.get();
    }

    /** This server's rows now: every device it counted, what it counted before its start included. */
    List<Row> rows(int serverId) {
        Map<String, Row> out = new TreeMap<>();
        for (Map.Entry<String, Table> e : byName.entrySet()) {
            Table t = e.getValue();
            for (int i = 0; i <= t.mask; i++) {
                long key = t.keys.get(i);
                if (key == 0) {
                    continue;
                }
                String mac = hex(key - 1);
                int a = t.address.get(i);
                Row now = new Row(
                        serverId,
                        e.getKey(),
                        mac,
                        Instant.ofEpochMilli(t.first.get(i)),
                        Instant.ofEpochMilli(t.last.get(i)),
                        a == 0 ? "" : NasActivity.ipv4(a),
                        t.access.get(i),
                        t.accounting.get(i),
                        t.accepted.get(i),
                        t.rejected.get(i),
                        t.refused.get(i),
                        t.secret.get(i) == PREVIOUS ? "previous" : "current");
                out.put(e.getKey() + "|" + mac, plus(before.get(e.getKey() + "|" + mac), now));
            }
        }
        before.forEach((key, row) -> out.putIfAbsent(key, row)); // seen before the start, not since
        return new ArrayList<>(out.values());
    }

    /** A row counted before the start and the counts since, as one. */
    private static Row plus(Row before, Row now) {
        if (before == null) {
            return now;
        }
        boolean earlier = before.firstSeen().isBefore(now.firstSeen());
        return new Row(
                now.serverId(),
                now.nas(),
                now.mac(),
                earlier ? before.firstSeen() : now.firstSeen(),
                now.lastSeen(),
                now.lastFrom().isEmpty() ? before.lastFrom() : now.lastFrom(),
                before.access() + now.access(),
                before.accounting() + now.accounting(),
                before.accepted() + now.accepted(),
                before.rejected() + now.rejected(),
                before.refused() + now.refused(),
                now.secret());
    }

    /** The rows that changed since they were last written. */
    List<Row> changed(int serverId) {
        synchronized (written) {
            return rows(serverId).stream()
                    .filter(r -> !r.equals(written.get(r.nas() + "|" + r.mac())))
                    .toList();
        }
    }

    /** {@code rows} are in the database now. */
    void written(List<Row> rows) {
        synchronized (written) {
            rows.forEach(r -> written.put(r.nas() + "|" + r.mac(), r));
        }
    }

    /** What this server wrote before it started: its counts go on from there. */
    void restore(List<Row> mine) {
        Map<String, Row> b = new HashMap<>();
        mine.forEach(r -> b.put(r.nas() + "|" + r.mac(), r));
        before = Map.copyOf(b);
        synchronized (written) {
            written.putAll(b);
        }
    }

    /** Forgets the entries not in {@code names} (removed by a reload). */
    void keepOnly(Set<String> names) {
        byName.keySet().retainAll(names);
        Map<String, Row> b = new HashMap<>(before);
        if (b.values().removeIf(r -> !names.contains(r.nas()))) {
            before = Map.copyOf(b);
        }
    }

    /** The rows of every server for entry {@code nas}, added up by MAC, the latest first. */
    static List<Device> total(String nas, List<Row> rows) {
        Map<String, Device> out = new TreeMap<>();
        for (Row r : rows) {
            if (!r.nas().equals(nas)) {
                continue;
            }
            Device was = out.get(r.mac());
            if (was == null) {
                out.put(
                        r.mac(),
                        new Device(
                                r.mac(),
                                r.firstSeen(),
                                r.lastSeen(),
                                r.lastFrom(),
                                r.access(),
                                r.accounting(),
                                r.accepted(),
                                r.rejected(),
                                r.refused(),
                                r.secret()));
                continue;
            }
            boolean later = r.lastSeen().isAfter(was.lastSeen());
            out.put(
                    r.mac(),
                    new Device(
                            r.mac(),
                            r.firstSeen().isBefore(was.firstSeen()) ? r.firstSeen() : was.firstSeen(),
                            later ? r.lastSeen() : was.lastSeen(),
                            later && !r.lastFrom().isEmpty() ? r.lastFrom() : was.lastFrom(),
                            was.access() + r.access(),
                            was.accounting() + r.accounting(),
                            was.accepted() + r.accepted(),
                            was.rejected() + r.rejected(),
                            was.refused() + r.refused(),
                            later ? r.secret() : was.secret()));
        }
        List<Device> list = new ArrayList<>(out.values());
        list.sort(Comparator.comparing(Device::lastSeen).reversed().thenComparing(Device::mac));
        return list;
    }

    /** A MAC as 12 lower-case hex digits. */
    static String hex(long mac) {
        String digits = Long.toHexString(mac);
        return "0".repeat(Math.max(0, 12 - digits.length())) + digits;
    }

    /** A MAC as {@code aa:bb:cc:dd:ee:ff}. */
    static String colons(String hex) {
        StringBuilder b = new StringBuilder(17);
        for (int i = 0; i < 12; i += 2) {
            if (i > 0) {
                b.append(':');
            }
            b.append(hex, i, i + 2);
        }
        return b.toString();
    }

    private static long mix(long k) { // MurmurHash3's finaliser: neighbouring MACs land apart
        k ^= k >>> 33;
        k *= 0xff51afd7ed558ccdL;
        k ^= k >>> 33;
        k *= 0xc4ceb9fe1a85ec53L;
        k ^= k >>> 33;
        return k;
    }
}

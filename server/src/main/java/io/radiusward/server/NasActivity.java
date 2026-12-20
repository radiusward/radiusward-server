/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.radius.codec.RadiusPacket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * What each NAS entry sends and what it is answered, and who sends without being one (ADR 0075): counters per entry
 * (Access-Requests, accounting requests, accepted, rejected, the last request and where from), and the recent unknown
 * senders with what they looked like (the request's kind, its NAS-Identifier), so a console can show "silent for an
 * hour" and offer "add as NAS client". Since this server started; a reload keeps an entry's counters by its name.
 *
 * <p>On the hot path nothing is allocated once an entry has been seen: its counters are found by its name in a
 * concurrent map, and an unknown sender goes into a fixed table of its receiving thread (one writer each), the
 * oldest replaced when it is full. IPv6 senders are counted, not listed.
 */
final class NasActivity {

    /** The request kinds an unknown sender is listed with. */
    static final int ACCESS = 1;

    static final int ACCOUNTING = 2;

    /** How many unknown senders each receiving thread keeps. */
    static final int SLOTS = 64;

    /** The longest NAS-Identifier kept of an unknown sender, in bytes. */
    static final int NAS_IDENTIFIER_MAX = 64;

    private static final int NAS_IDENTIFIER = 32;

    /** One entry's counters. */
    static final class Counters {
        final AtomicLong access = new AtomicLong();
        final AtomicLong accounting = new AtomicLong();
        final AtomicLong accepted = new AtomicLong();
        final AtomicLong rejected = new AtomicLong();
        volatile long lastMillis;
        volatile int lastAddress; // IPv4, 0 when not known (a stream, IPv6)
    }

    /** An entry's counters as read. */
    record Snapshot(long access, long accounting, long accepted, long rejected, long lastMillis, String lastFrom) {

        static final Snapshot NONE = new Snapshot(0, 0, 0, 0, 0, "");
    }

    /** An unknown sender as read. */
    record Unknown(
            String address, String virtualServer, String kind, long requests, long lastMillis, String nasIdentifier) {}

    private final ConcurrentHashMap<String, Counters> byName = new ConcurrentHashMap<>();

    /** Unknown IPv6 packets: counted, not listed. */
    private final AtomicLong unknown6 = new AtomicLong();

    /** One receiving thread's table of unknown senders: written by it alone, read by the API. */
    static final class Senders {
        final int[] address = new int[SLOTS];
        final int[] virtualServer = new int[SLOTS];
        final int[] kind = new int[SLOTS];
        final long[] requests = new long[SLOTS];
        final long[] lastMillis = new long[SLOTS];
        final byte[][] nasIdentifier = new byte[SLOTS][NAS_IDENTIFIER_MAX];
        final int[] nasIdentifierLength = new int[SLOTS];
    }

    private final Senders accessSenders = new Senders();
    private final Senders accountingSenders = new Senders();

    /** The table of the thread that receives Access-Requests. */
    Senders accessSenders() {
        return accessSenders;
    }

    /** The table of the thread that receives Accounting-Requests. */
    Senders accountingSenders() {
        return accountingSenders;
    }

    private Counters of(NasClient nas) {
        Counters c = byName.get(nas.name());
        return c != null ? c : byName.computeIfAbsent(nas.name(), n -> new Counters()); // once per entry
    }

    /** A request of entry {@code nas}: an Access-Request, or accounting when {@code accounting}. */
    void request(NasClient nas, InetAddress from, boolean accounting, long nowMillis) {
        Counters c = of(nas);
        (accounting ? c.accounting : c.access).incrementAndGet();
        c.lastMillis = nowMillis;
        if (from instanceof Inet4Address) {
            c.lastAddress = from.hashCode(); // the address as an int, without allocating
        }
    }

    /** Entry {@code nas}'s Access-Request decided: {@link AccessHandler#ACCEPT} or {@link AccessHandler#REJECT}. */
    void decided(NasClient nas, int code) {
        if (code == AccessHandler.ACCEPT) {
            of(nas).accepted.incrementAndGet();
        } else if (code == AccessHandler.REJECT) {
            of(nas).rejected.incrementAndGet();
        }
    }

    /** A packet from no NAS entry of virtual server {@code virtualServer}, into the receiving thread's table. */
    void unknown(Senders table, InetAddress from, int virtualServer, int kind, RadiusPacket packet, long nowMillis) {
        if (!(from instanceof Inet4Address)) {
            unknown6.incrementAndGet();
            return;
        }
        int address = from.hashCode();
        int slot = -1;
        int oldest = 0;
        for (int i = 0; i < SLOTS; i++) {
            if (table.requests[i] > 0 && table.address[i] == address && table.virtualServer[i] == virtualServer) {
                slot = i;
                break;
            }
            if (table.requests[i] == 0 || table.lastMillis[i] < table.lastMillis[oldest]) {
                oldest = table.requests[oldest] == 0 ? oldest : i;
            }
        }
        if (slot < 0) { // a new sender: the free or oldest slot
            slot = oldest;
            table.address[slot] = address;
            table.virtualServer[slot] = virtualServer;
            table.requests[slot] = 0;
            table.nasIdentifierLength[slot] = 0;
        }
        table.kind[slot] = kind;
        table.requests[slot]++;
        table.lastMillis[slot] = nowMillis;
        int at = packet.findAttribute(NAS_IDENTIFIER);
        if (at >= 0) {
            int length = Math.min(packet.valueLength(at), NAS_IDENTIFIER_MAX);
            packet.buffer().getBytes(packet.valueOffset(at), table.nasIdentifier[slot], 0, length);
            table.nasIdentifierLength[slot] = length;
        }
    }

    /** Entry {@code name}'s counters since start, or none yet. */
    Snapshot of(String name) {
        Counters c = byName.get(name);
        if (c == null) {
            return Snapshot.NONE;
        }
        int a = c.lastAddress;
        return new Snapshot(
                c.access.get(),
                c.accounting.get(),
                c.accepted.get(),
                c.rejected.get(),
                c.lastMillis,
                a == 0 ? "" : ipv4(a));
    }

    /** Forgets the entries not in {@code names} (removed by a reload). */
    void keepOnly(java.util.Set<String> names) {
        byName.keySet().retainAll(names);
    }

    /** The unknown senders listed, the latest first; {@code names}: the virtual servers by index. */
    List<Unknown> unknown(java.util.function.IntFunction<String> names) {
        List<Unknown> out = new ArrayList<>();
        for (Senders t : List.of(accessSenders, accountingSenders)) {
            for (int i = 0; i < SLOTS; i++) {
                long requests = t.requests[i];
                if (requests == 0) {
                    continue;
                }
                String name = names.apply(t.virtualServer[i]);
                out.add(new Unknown(
                        ipv4(t.address[i]),
                        name == null ? "" : name,
                        t.kind[i] == ACCOUNTING ? "Accounting-Request" : "Access-Request",
                        requests,
                        t.lastMillis[i],
                        new String(
                                t.nasIdentifier[i],
                                0,
                                t.nasIdentifierLength[i],
                                java.nio.charset.StandardCharsets.UTF_8)));
            }
        }
        out.sort(Comparator.comparingLong(Unknown::lastMillis).reversed());
        return out;
    }

    /** Unknown IPv6 packets since start: counted, not listed. */
    long unknown6() {
        return unknown6.get();
    }

    static String ipv4(int a) {
        return ((a >>> 24) & 0xff) + "." + ((a >>> 16) & 0xff) + "." + ((a >>> 8) & 0xff) + "." + (a & 0xff);
    }
}

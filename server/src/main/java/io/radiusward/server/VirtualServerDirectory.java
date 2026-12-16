/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.nio.charset.StandardCharsets;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * Who each virtual server index is (ADR 0074), for every part of a RADIUS server that needs it: the agents (the name a
 * command carries, the salt of its user keys), the workers (the same for logins, logs and traces) and CoA. One
 * immutable {@link Table}, replaced whole by a reload with one volatile write, so no part is ever ahead of or behind
 * another, and none grows a table of its own.
 *
 * <p>A removed virtual server keeps its entry, marked {@link Entry#removed}: its index is never given to another
 * (V5a), so a request already on its way is still keyed and named as its own, never as {@code default}'s. Reading an
 * entry allocates nothing.
 */
final class VirtualServerDirectory {

    /**
     * One virtual server's identity.
     *
     * @param nameBytes its name as ASCII bytes for commands; empty for {@code default}, which commands leave out
     * @param salt what its user keys mix in (V3); 0 for {@code default}, whose keys are as before virtual servers
     * @param removed a reload removed it; its identity stays for what is still on its way
     */
    record Entry(int index, String name, UnsafeBuffer nameBytes, long salt, boolean removed) {}

    /** The virtual servers and every index's entry, as one reload left them. */
    static final class Table {
        private final VirtualServers servers;
        private final Entry[] entries;

        private Table(VirtualServers servers, Entry[] entries) {
            this.servers = servers;
            this.entries = entries;
        }

        /** The virtual servers in use now. */
        VirtualServers servers() {
            return servers;
        }

        /** Index {@code index}'s entry; {@code default}'s for an index never given (no request has one). */
        Entry entry(int index) {
            Entry e = index >= 0 && index < entries.length ? entries[index] : null;
            return e == null ? entries[0] : e;
        }

        int size() {
            return entries.length;
        }
    }

    private volatile Table table;

    VirtualServerDirectory(VirtualServers servers) {
        this.table = next(null, servers);
    }

    /** The table as the last reload left it; read once per request and used for all of it. */
    Table table() {
        return table;
    }

    /** The virtual servers after a reload: one new table, published at once to every part. */
    synchronized void publish(VirtualServers servers) {
        this.table = next(table, servers);
    }

    private static Table next(Table previous, VirtualServers servers) {
        Entry[] entries = new Entry[Math.max(servers.size(), previous == null ? 1 : previous.entries.length)];
        if (previous != null) {
            for (Entry e : previous.entries) {
                if (e != null) {
                    entries[e.index()] =
                            e.removed() ? e : new Entry(e.index(), e.name(), e.nameBytes(), e.salt(), true);
                }
            }
        }
        for (VirtualServers.VirtualServer v : servers.all()) {
            Entry was = entries[v.index()];
            entries[v.index()] = was != null && was.name().equals(v.name())
                    ? new Entry(v.index(), v.name(), was.nameBytes(), was.salt(), false) // the same identity
                    : new Entry(
                            v.index(),
                            v.name(),
                            new UnsafeBuffer(
                                    v.index() == 0 ? new byte[0] : v.name().getBytes(StandardCharsets.US_ASCII)),
                            v.index() == 0 ? 0 : UserKeys.salt(v.name()),
                            false);
        }
        return new Table(servers, entries);
    }
}

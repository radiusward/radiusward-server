/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.management.PrometheusWriter;
import java.util.ArrayList;
import java.util.List;

/**
 * Decides each Access-Request with the handler of the virtual server it arrived on (ADR 0074, V2a): {@code default}'s,
 * or a virtual server's own when its configuration has {@code virtual-server.<name>.auth.*} keys. Each handler keeps
 * its per-worker state apart (the context holds one slot per distinct handler), so two never see each other's caches.
 * Allocation-free per request.
 */
final class VirtualServerHandlers implements AccessHandler, AutoCloseable {

    /** The handlers by virtual server, each one's state slot, how many distinct: replaced whole on a reload (V5a). */
    private static final class Table { // a class, not a record: arrays, compared by identity only
        final AccessHandler[] byVirtualServer;
        final int[] slot;
        final int distinct;
        final List<AccessHandler> own;

        Table(AccessHandler[] byVirtualServer, int[] slot, int distinct, List<AccessHandler> own) {
            this.byVirtualServer = byVirtualServer;
            this.slot = slot;
            this.distinct = distinct;
            this.own = own;
        }
    }

    private volatile Table table;

    VirtualServerHandlers(AccessHandler[] byVirtualServer) {
        this.table = table(byVirtualServer, List.of());
    }

    /**
     * The handlers by index; a handler already here keeps its state slot, so the workers' caches survive a reload, and
     * a new one is added after them.
     */
    private static Table table(AccessHandler[] byVirtualServer, List<AccessHandler> order) {
        AccessHandler[] by = byVirtualServer.clone();
        int[] slot = new int[by.length];
        List<AccessHandler> slots = new ArrayList<>(order);
        List<AccessHandler> others = new ArrayList<>();
        for (int i = 0; i < by.length; i++) {
            AccessHandler h = by[i] == null ? by[0] : by[i]; // an index a reload removed: default's, never used
            by[i] = h;
            int s = indexOf(slots, h);
            if (s < 0) {
                s = slots.size();
                slots.add(h);
            }
            slot[i] = s;
            if (i > 0 && h != by[0] && indexOf(others, h) < 0) {
                others.add(h);
            }
        }
        return new Table(by, slot, slots.size(), List.copyOf(others));
    }

    private static int indexOf(List<AccessHandler> list, AccessHandler h) {
        for (int i = 0; i < list.size(); i++) {
            if (list.get(i) == h) {
                return i;
            }
        }
        return -1;
    }

    /** The handlers after a reload (V5a): grown by new virtual servers, the existing ones as they were. */
    synchronized void replace(AccessHandler[] byVirtualServer) {
        Table t = table;
        List<AccessHandler> order = new ArrayList<>();
        for (int i = 0; i < t.byVirtualServer.length; i++) {
            if (indexOf(order, t.byVirtualServer[i]) < 0) {
                order.add(t.byVirtualServer[i]);
            }
        }
        this.table = table(byVirtualServer, order);
    }

    /** Whether any virtual server decides with a handler of its own. */
    boolean any() {
        return table.distinct > 1;
    }

    AccessHandler forVirtualServer(int index) {
        AccessHandler[] by = table.byVirtualServer;
        return index < by.length ? by[index] : by[0];
    }

    /** How many virtual servers it has handlers for. */
    int size() {
        return table.byVirtualServer.length;
    }

    /** The handlers of their own, without {@code default}'s. */
    List<AccessHandler> own() {
        return table.own;
    }

    @Override
    public int handle(AccessContext context) {
        Table t = table;
        int index = context.virtualServer();
        Object[] states = context.handlerState() instanceof Object[] s ? s : null;
        if (states == null || states.length < t.distinct) {
            states = states == null ? new Object[t.distinct] : java.util.Arrays.copyOf(states, t.distinct);
        }
        int at = t.slot[index];
        context.handlerState(states[at]);
        try {
            return t.byVirtualServer[index].handle(context);
        } finally {
            states[at] = context.handlerState();
            context.handlerState(states);
        }
    }

    private volatile VirtualServerDirectory directory;

    /** Who each index is: the name a virtual server's own stores' metrics carry. */
    void directory(VirtualServerDirectory directory) {
        this.directory = directory;
    }

    /**
     * {@code default}'s series, and the store look-ups of every virtual server with stores of its own in the same
     * families, labelled {@code virtual_server}: a tenant's store that fails shows. A removed one's are left out.
     */
    @Override
    public void writeMetrics(PrometheusWriter w, String radiusServer) {
        Table t = table;
        AccessHandler first = t.byVirtualServer[0];
        java.util.SortedMap<String, java.util.SortedMap<String, StoreLookups>> own = new java.util.TreeMap<>();
        VirtualServerDirectory d = directory;
        if (d != null) {
            VirtualServerDirectory.Table names = d.table();
            for (int i = 1; i < t.byVirtualServer.length; i++) {
                AccessHandler h = t.byVirtualServer[i];
                VirtualServerDirectory.Entry e = names.entry(i);
                if (h != first && h instanceof StoreAccessHandler s && e.index() == i && !e.removed()) {
                    own.put(e.name(), s.metrics().lookups());
                }
            }
        }
        if (first instanceof StoreAccessHandler s) {
            s.writeMetrics(w, radiusServer, own);
        } else {
            first.writeMetrics(w, radiusServer);
        }
    }

    /** Closes the virtual servers' own handlers; {@code default}'s is the RADIUS server's to close. */
    @Override
    public void close() throws Exception {
        for (AccessHandler h : table.own) {
            if (h instanceof AutoCloseable c) {
                c.close();
            }
        }
    }
}

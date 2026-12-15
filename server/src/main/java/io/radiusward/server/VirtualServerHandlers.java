/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.management.PrometheusWriter;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;

/**
 * Decides each Access-Request with the handler of the virtual server it arrived on (ADR 0074, V2a): {@code default}'s,
 * or a virtual server's own when its configuration has {@code virtual-server.<name>.auth.*} keys. Each handler keeps
 * its per-worker state apart (the context holds one slot per distinct handler), so two never see each other's caches.
 * Allocation-free per request.
 */
final class VirtualServerHandlers implements AccessHandler, AutoCloseable {

    /** By virtual server index; the same object where a virtual server uses {@code default}'s. */
    private final AccessHandler[] byVirtualServer;
    /** The slot of each virtual server's handler in the context's state array. */
    private final int[] slot;

    private final int distinct;
    /** The handlers of their own, besides {@code default}'s: closed with this. */
    private final List<AccessHandler> own;

    VirtualServerHandlers(AccessHandler[] byVirtualServer) {
        this.byVirtualServer = byVirtualServer.clone();
        this.slot = new int[byVirtualServer.length];
        IdentityHashMap<AccessHandler, Integer> slots = new IdentityHashMap<>();
        List<AccessHandler> others = new ArrayList<>();
        for (int i = 0; i < byVirtualServer.length; i++) {
            AccessHandler h = byVirtualServer[i];
            Integer s = slots.get(h);
            if (s == null) {
                s = slots.size();
                slots.put(h, s);
                if (i > 0) {
                    others.add(h);
                }
            }
            slot[i] = s;
        }
        this.distinct = slots.size();
        this.own = List.copyOf(others);
    }

    /** Whether any virtual server decides with a handler of its own. */
    boolean any() {
        return distinct > 1;
    }

    AccessHandler forVirtualServer(int index) {
        return byVirtualServer[index];
    }

    /** The handlers of virtual servers' own, without {@code default}'s. */
    List<AccessHandler> own() {
        return own;
    }

    @Override
    public int handle(AccessContext context) {
        int index = context.virtualServer();
        Object[] states = context.handlerState() instanceof Object[] s ? s : null;
        if (states == null) {
            states = new Object[distinct]; // once per worker context
        }
        int at = slot[index];
        context.handlerState(states[at]);
        try {
            return byVirtualServer[index].handle(context);
        } finally {
            states[at] = context.handlerState();
            context.handlerState(states);
        }
    }

    /** {@code default}'s series only: a virtual server's own stores would repeat its labels. */
    @Override
    public void writeMetrics(PrometheusWriter w, String radiusServer) {
        byVirtualServer[0].writeMetrics(w, radiusServer);
    }

    /** Closes the virtual servers' own handlers; {@code default}'s is the RADIUS server's to close. */
    @Override
    public void close() throws Exception {
        for (AccessHandler h : own) {
            if (h instanceof AutoCloseable c) {
                c.close();
            }
        }
    }
}

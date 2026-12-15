/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.util.concurrent.atomic.AtomicLongArray;

/**
 * Requests per virtual server (ADR 0074): counted by the agents as they arrive, read by {@code /state} and
 * {@code /metrics}. Allocation-free; one writer per kind (the accounting agent, the auth agent).
 */
public final class VirtualServerStats {

    private final AtomicLongArray accounting;
    private final AtomicLongArray access;
    private final AtomicLongArray unknownNas;

    public VirtualServerStats(int virtualServers) {
        accounting = new AtomicLongArray(virtualServers);
        access = new AtomicLongArray(virtualServers);
        unknownNas = new AtomicLongArray(virtualServers);
    }

    /** A packet on virtual server {@code index}'s accounting socket; {@code unknown}: from no NAS entry of it. */
    void accounting(int index, boolean unknown) {
        accounting.lazySet(index, accounting.get(index) + 1); // one writer
        if (unknown) {
            unknownNas.incrementAndGet(index);
        }
    }

    /** A packet on virtual server {@code index}'s authentication socket. */
    void access(int index, boolean unknown) {
        access.lazySet(index, access.get(index) + 1);
        if (unknown) {
            unknownNas.incrementAndGet(index);
        }
    }

    public long accounting(int index) {
        return accounting.get(index);
    }

    public long access(int index) {
        return access.get(index);
    }

    /** Packets from addresses that are no NAS entry of this virtual server (on either socket). */
    public long unknownNas(int index) {
        return unknownNas.get(index);
    }
}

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
    /** What each NAS entry sends and is answered, and the unknown senders (ADR 0075). */
    private final NasActivity nasActivity = new NasActivity();

    /** Per NAS entry, and the unknown senders. */
    NasActivity nas() {
        return nasActivity;
    }

    /** Access-Request decisions per virtual server: accepted, rejected, challenged, in turn. */
    private final AtomicLongArray decisions;

    public VirtualServerStats(int virtualServers) {
        accounting = new AtomicLongArray(virtualServers);
        access = new AtomicLongArray(virtualServers);
        unknownNas = new AtomicLongArray(virtualServers);
        decisions = new AtomicLongArray(virtualServers * 3);
    }

    /** What decides an Access-Request of virtual server {@code index}: {@link AccessHandler#ACCEPT} and the others. */
    void decided(int index, int code) {
        int at = switch (code) {
            case AccessHandler.ACCEPT -> 0;
            case AccessHandler.REJECT -> 1;
            case AccessHandler.CHALLENGE -> 2;
            default -> -1;
        };
        if (at >= 0 && index >= 0 && index * 3 + at < decisions.length()) {
            decisions.incrementAndGet(index * 3 + at); // the workers, several at once
        }
    }

    /** Virtual server {@code index}'s Access-Requests accepted ({@code 0}), rejected ({@code 1}), challenged. */
    public long decisions(int index, int which) {
        return decisions.get(index * 3 + which);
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

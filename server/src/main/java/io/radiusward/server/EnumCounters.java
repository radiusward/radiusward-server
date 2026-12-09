/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.management.JsonWriter;
import io.radiusward.common.management.PrometheusWriter;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLongArray;

/**
 * One counter per value of an enum, bumped without allocating, written to {@code /metrics} as one sample per value
 * labelled {@code result="<value in lower case>"} and to {@code /state} as one field per value. {@link #increment}
 * is safe from any thread; {@link #incrementSingleWriter} is cheaper, for a counter only one thread writes. The
 * labels are made once, so a scrape lowercases nothing.
 */
final class EnumCounters<E extends Enum<E>> {

    private final E[] values;
    private final String[] labels;
    private final AtomicLongArray counts;

    EnumCounters(Class<E> type) {
        this.values = type.getEnumConstants();
        this.labels = new String[values.length];
        for (E v : values) {
            labels[v.ordinal()] = v.name().toLowerCase(Locale.ROOT);
        }
        this.counts = new AtomicLongArray(values.length);
    }

    void increment(E counter) {
        counts.incrementAndGet(counter.ordinal());
    }

    /** An increment by the counter's only writer: a plain read and a release write, no atomic add. */
    void incrementSingleWriter(E counter) {
        int i = counter.ordinal();
        counts.setRelease(i, counts.getPlain(i) + 1);
    }

    void add(E counter, long n) {
        counts.addAndGet(counter.ordinal(), n);
    }

    long get(E counter) {
        return counts.get(counter.ordinal());
    }

    /** The samples of a counter family the caller has started, each with {@code server} and {@code result}. */
    void write(PrometheusWriter w, String radiusServer) {
        for (E v : values) {
            w.sample(counts.get(v.ordinal()), "server", radiusServer, "result", labels[v.ordinal()]);
        }
    }

    /** As {@link #write(PrometheusWriter, String)}, with one more label before {@code result}, such as the home server. */
    void write(PrometheusWriter w, String radiusServer, String label, String value) {
        for (E v : values) {
            w.sample(counts.get(v.ordinal()), "server", radiusServer, label, value, "result", labels[v.ordinal()]);
        }
    }

    /** One field per value, named as its {@code result} label, into an object the caller has opened. */
    void write(JsonWriter json) {
        for (E v : values) {
            json.field(labels[v.ordinal()], counts.get(v.ordinal()));
        }
    }
}

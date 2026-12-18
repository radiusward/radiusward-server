/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.ConfigException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeSet;

/**
 * Indexes by key that a reload keeps: a key keeps its index, a new key takes the next one, and a removed key's index
 * is never given to another (a connection still open on it would be counted as the new one's). Behind the stream
 * entries ({@link StreamClients}) and the TACACS+ devices ({@link TacacsDevices}). Immutable.
 */
final class StableIndexes {

    /** The most indexes given since start, removed ones included: the size of the arrays that count by index. */
    static final int MAX = 0xFFFF;

    static final StableIndexes NONE = new StableIndexes(new String[0], Map.of());

    /** Each index's key; removed ones keep theirs. */
    private final String[] keys;
    /** Every key ever given an index. */
    private final Map<String, Integer> byKey;

    private StableIndexes(String[] keys, Map<String, Integer> byKey) {
        this.keys = keys;
        this.byKey = byKey;
    }

    /**
     * {@code previous}'s indexes, and the next free ones for the keys of {@code wanted} it has not seen, in key order.
     *
     * @param what what is numbered, for the message when more than {@link #MAX} indexes would be given
     */
    static StableIndexes of(Iterable<String> wanted, StableIndexes previous, String what) {
        java.util.List<String> added = new java.util.ArrayList<>();
        for (String key : new TreeSet<>(java.util.stream.StreamSupport.stream(wanted.spliterator(), false)
                .toList())) {
            if (!previous.byKey.containsKey(key)) {
                added.add(key);
            }
        }
        if (previous.keys.length + added.size() > MAX) {
            throw new ConfigException("nas: more than " + MAX + " " + what + " given an index since start, removed"
                    + " ones included; restart the RADIUS server to number them again");
        }
        if (added.isEmpty()) {
            return previous;
        }
        String[] keys = Arrays.copyOf(previous.keys, previous.keys.length + added.size());
        Map<String, Integer> byKey = new HashMap<>(previous.byKey);
        int next = previous.keys.length;
        for (String key : added) {
            keys[next] = key;
            byKey.put(key, next++);
        }
        return new StableIndexes(keys, Map.copyOf(byKey));
    }

    /** {@code key}'s index; {@code -1} if it never had one. */
    int index(String key) {
        Integer i = byKey.get(key);
        return i == null ? -1 : i;
    }

    /** Index {@code i}'s key, kept after it was removed; {@code null} outside the table. */
    String key(int i) {
        return i >= 0 && i < keys.length ? keys[i] : null;
    }

    /** As many indexes as given since start: the length of the arrays by index. */
    int size() {
        return keys.length;
    }

    /**
     * Whether a connection of an entry matched as {@code was} must close now that it is {@code now}: removed
     * ({@code null}), moved to another virtual server, or matched by other addresses. A changed secret alone does not.
     */
    static boolean movedOrGone(NasClient was, int virtualServerWas, NasClient now, int virtualServerNow) {
        return now == null
                || virtualServerWas != virtualServerNow
                || was.network() != now.network()
                || was.prefixLength() != now.prefixLength()
                || !Arrays.equals(was.network6(), now.network6());
    }
}

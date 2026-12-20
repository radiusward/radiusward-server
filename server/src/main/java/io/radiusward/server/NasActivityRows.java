/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Activity rows as kept in the configuration database, one per RADIUS server (ADR 0075), and how they add up: counts
 * summed over the servers, the last request the latest of any.
 */
final class NasActivityRows {

    private NasActivityRows() {}

    /** One server's counters of one NAS entry, since that server first counted it. */
    record Activity(
            int serverId,
            String name,
            long access,
            long accounting,
            long accepted,
            long rejected,
            Instant lastSeen,
            String lastFrom) {}

    /** One server's unknown sender. */
    record Unknown(
            int serverId,
            String address,
            String virtualServer,
            String kind,
            long requests,
            Instant lastSeen,
            String nasIdentifier) {}

    /** The rows of every server added up by entry name. */
    static Map<String, NasActivity.Snapshot> total(List<Activity> rows) {
        Map<String, NasActivity.Snapshot> out = new TreeMap<>();
        for (Activity r : rows) {
            NasActivity.Snapshot was = out.getOrDefault(r.name(), NasActivity.Snapshot.NONE);
            long seen = r.lastSeen() == null ? 0 : r.lastSeen().toEpochMilli();
            boolean later = seen > was.lastMillis();
            out.put(
                    r.name(),
                    new NasActivity.Snapshot(
                            was.access() + r.access(),
                            was.accounting() + r.accounting(),
                            was.accepted() + r.accepted(),
                            was.rejected() + r.rejected(),
                            Math.max(seen, was.lastMillis()),
                            later ? (r.lastFrom() == null ? "" : r.lastFrom()) : was.lastFrom()));
        }
        return out;
    }

    /** The unknown senders of every server added up by address and virtual server, the latest first. */
    static List<NasActivity.Unknown> unknownTotal(List<Unknown> rows) {
        Map<String, NasActivity.Unknown> out = new TreeMap<>();
        for (Unknown r : rows) {
            String key = r.address() + "|" + r.virtualServer();
            NasActivity.Unknown was = out.get(key);
            long seen = r.lastSeen().toEpochMilli();
            if (was == null) {
                out.put(
                        key,
                        new NasActivity.Unknown(
                                r.address(), r.virtualServer(), r.kind(), r.requests(), seen, r.nasIdentifier()));
            } else {
                boolean later = seen > was.lastMillis();
                out.put(
                        key,
                        new NasActivity.Unknown(
                                r.address(),
                                r.virtualServer(),
                                later ? r.kind() : was.kind(),
                                was.requests() + r.requests(),
                                Math.max(seen, was.lastMillis()),
                                later && !r.nasIdentifier().isEmpty() ? r.nasIdentifier() : was.nasIdentifier()));
            }
        }
        List<NasActivity.Unknown> list = new ArrayList<>(out.values());
        list.sort(Comparator.comparingLong(NasActivity.Unknown::lastMillis).reversed());
        return list;
    }
}

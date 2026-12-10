/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import java.util.List;

/**
 * What a sink writes in one go: the applied events of the log range ({@code fromPosition}, {@code toPosition}],
 * the latest snapshot of every session that changed in it (at most one per session), and the TACACS+ accounting
 * records committed in it (ADR 0070).
 *
 * @param epoch lease epoch of the exporter; transactional sinks store it with the checkpoint and refuse to
 *     write when a newer epoch has written ({@link FencedException})
 * @param lastEventTime commit time of the entry at {@code toPosition}
 * @param tacacs the TACACS+ accounting records, in log order; insert if absent by {@link TacacsRecord#eventId()}
 */
public record Batch(
        String sink,
        long epoch,
        long fromPosition,
        long toPosition,
        long lastEventTime,
        List<ExportEvent> events,
        List<SessionSnapshot> sessions,
        List<TacacsRecord> tacacs) {

    public Batch {
        tacacs = tacacs == null ? List.of() : tacacs;
    }

    /** A batch without TACACS+ records: as sinks and tests built it before them, so they compile unchanged. */
    public Batch(
            String sink,
            long epoch,
            long fromPosition,
            long toPosition,
            long lastEventTime,
            List<ExportEvent> events,
            List<SessionSnapshot> sessions) {
        this(sink, epoch, fromPosition, toPosition, lastEventTime, events, sessions, List.of());
    }
}

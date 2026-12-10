/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import java.util.List;
import java.util.UUID;

/**
 * What a sink stored, read back from its store: for checks such as {@code radiusward admin verify-export}, which
 * compares it with the acknowledged sessions. A sink offers it through {@link SinkProvider#exportedSessions}.
 */
public interface ExportedSessions extends AutoCloseable {

    /**
     * A session as the store holds it: the newest snapshot the sink wrote.
     *
     * @param stopped whether the session ended
     * @param sessionSeconds {@code Acct-Session-Time} as stored, 0 when the store has none
     */
    record Stored(boolean stopped, long sessionSeconds) {}

    /** The stored session, or {@code null} when the store has none for this key. */
    Stored session(UUID sessionKey) throws Exception;

    /**
     * The TACACS+ accounting records (ADR 0070) the store holds for a task of a device, one entry per record, by
     * {@link TacacsRecord#type()} ({@code start}, {@code watchdog}, {@code stop}, …) in log order; a record stored
     * twice under one {@code eventId} counts once, as consumers must count it. Empty when there are none.
     *
     * @throws UnsupportedOperationException if this store cannot read TACACS+ records back
     */
    default List<String> tacacsRecords(int deviceId, String taskId) throws Exception {
        throw new UnsupportedOperationException("TACACS+ records cannot be read back from this store");
    }

    @Override
    void close();
}

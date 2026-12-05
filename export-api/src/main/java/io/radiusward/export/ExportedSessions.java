/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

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

    @Override
    void close();
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.time.Instant;

/** A port as a RADIUS server reports it (V6d): a row of {@code server_port_state}. */
record PortStateRow(
        int serverId,
        String virtualServer,
        String transport,
        String address,
        int port,
        String state,
        String error,
        Long requestsPerMinute,
        Boolean exposed,
        Instant updatedAt,
        boolean stale) {

    /** A row as a server reports it: not stale. */
    PortStateRow(
            int serverId,
            String virtualServer,
            String transport,
            String address,
            int port,
            String state,
            String error,
            Long requestsPerMinute,
            Boolean exposed,
            Instant updatedAt) {
        this(
                serverId,
                virtualServer,
                transport,
                address,
                port,
                state,
                error,
                requestsPerMinute,
                exposed,
                updatedAt,
                false);
    }
}

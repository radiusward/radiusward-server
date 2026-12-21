/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;

/**
 * The guests on each device behind a NAS entry (ADR 0077, D3): its open sessions in the PostgreSQL sink's {@code
 * accounting_session}, counted by {@code nas_device} within one virtual server, from {@code server.sessions.sql.url}.
 * Read for the management API, never on the packet path; one connection per question, as the operator asks.
 */
final class DeviceGuests {

    static final String QUERY = "SELECT nas_device, count(*) FROM accounting_session WHERE stopped_at IS NULL"
            + " AND nas_device IS NOT NULL AND virtual_server = ? GROUP BY nas_device";

    /** How long a count may take, in seconds. */
    static final int TIMEOUT_SECONDS = 5;

    private final String url;
    private final Properties properties;

    private DeviceGuests(String url, Properties properties) {
        this.url = url;
        this.properties = properties;
    }

    /** {@code null} without {@code server.sessions.sql.url}. */
    static DeviceGuests from(Config config) {
        String url = config.string("server.sessions.sql.url", "").trim();
        if (url.isEmpty()) {
            return null;
        }
        Properties p = new Properties();
        p.setProperty("user", config.string("server.sessions.sql.user", ""));
        p.setProperty("password", config.string("server.sessions.sql.password", ""));
        return new DeviceGuests(url, p);
    }

    /** The open sessions of every device of virtual server {@code virtualServer}, by its 12 hex digits. */
    Map<String, Long> open(String virtualServer) throws SQLException {
        try (Connection c = DriverManager.getConnection(url, properties);
                PreparedStatement st = c.prepareStatement(QUERY)) {
            st.setQueryTimeout(TIMEOUT_SECONDS);
            st.setString(1, virtualServer);
            try (ResultSet rs = st.executeQuery()) {
                Map<String, Long> out = new TreeMap<>();
                while (rs.next()) {
                    out.put(rs.getString(1), rs.getLong(2));
                }
                return out;
            }
        }
    }
}

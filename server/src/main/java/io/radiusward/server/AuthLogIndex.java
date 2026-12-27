/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Properties;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The authentication log's index by user (ADR 0058, amended): a user's last login without reading the whole log, which
 * is never shortened. On a log that is already long it takes a while, so it is built {@code CONCURRENTLY} on a thread
 * and a connection of its own: the servers go on writing. One server builds it, the others leave it to that one.
 */
final class AuthLogIndex {

    private static final Logger LOG = LogManager.getLogger(AuthLogIndex.class);

    private final String url;
    private final Properties properties;
    private final String index;
    private final String create;
    private final String drop;

    /** @param table {@code [schema.]name}, accepted by {@link AuthLog#from} only as a plain identifier */
    AuthLogIndex(String url, Properties properties, String table) {
        this.url = url;
        this.properties = properties;
        String name = table.replace('.', '_') + "_user_login";
        int dot = table.indexOf('.');
        this.index = dot < 0 ? name : table.substring(0, dot + 1) + name;
        this.create = "CREATE INDEX CONCURRENTLY IF NOT EXISTS " + name + " ON " + table
                + " (lower(username), reply, authdate DESC)";
        this.drop = "DROP INDEX CONCURRENTLY IF EXISTS " + index;
    }

    /** Builds it in the background when it is missing. */
    Thread start() {
        Thread t = new Thread(this::build, "auth-log-index");
        t.setDaemon(true);
        t.start();
        return t;
    }

    private void build() {
        try (Connection c = DriverManager.getConnection(url, properties)) {
            if (ready(c) || !locked(c)) { // the lock ends with the connection
                return;
            }
            try (Statement s = c.createStatement()) {
                if (!ready(c)) {
                    s.execute(drop); // one a stopped server left half built is never used
                    s.execute(create);
                    LOG.info("auth log: index {} is built", index);
                }
            }
        } catch (SQLException e) {
            LOG.warn(
                    "auth log: index {} could not be built, reading a user's last login stays slow: {}",
                    index,
                    e.toString());
        }
    }

    private boolean ready(Connection c) throws SQLException {
        return isTrue(c, "SELECT EXISTS (SELECT 1 FROM pg_index WHERE indexrelid = to_regclass(?) AND indisvalid)");
    }

    private boolean locked(Connection c) throws SQLException {
        return isTrue(c, "SELECT pg_try_advisory_lock(hashtextextended(?, 58))");
    }

    private boolean isTrue(Connection c, String sql) throws SQLException {
        try (PreparedStatement s = c.prepareStatement(sql)) {
            s.setString(1, index);
            try (ResultSet r = s.executeQuery()) {
                return r.next() && r.getBoolean(1);
            }
        }
    }
}

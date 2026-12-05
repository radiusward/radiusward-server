/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.admin;

import io.radiusward.export.ExportedSessions;
import io.radiusward.server.EventKeys;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * {@code radiusward admin verify-export}: every session of an acknowledgement log ({@code radclient load
 * --ack-log}) must be in the export with at least the acknowledged progress, and stopped if its Stop was acknowledged.
 * With a cluster connection the exported session must equal the replicated one. The export is the PostgreSQL sink's
 * {@code accounting_session} table, or any sink that can be read back ({@link ExportedSessions}, e.g. Kafka).
 */
public final class ExportVerifier {

    private ExportVerifier() {}

    public static AckVerifier.Report verify(Path ackLog, int nasId, Connection db, AckVerifier.SessionLookup cluster)
            throws Exception {
        return verify(ackLog, nasId, false, db, cluster);
    }

    /** As above; {@code byDevice}: the NAS entry identifies devices by NAS-Identifier (ADR 0019). */
    public static AckVerifier.Report verify(
            Path ackLog, int nasId, boolean byDevice, Connection db, AckVerifier.SessionLookup cluster)
            throws Exception {
        try (ExportedSessions table = accountingSession(db)) {
            return verify(ackLog, nasId, byDevice, table, "accounting_session", "database", cluster);
        }
    }

    /**
     * Against what a sink stored.
     *
     * @param where where a missing session was looked for, for the messages ("accounting_session", "topic x")
     * @param store what holds the export, for the messages ("database", "Kafka")
     */
    public static AckVerifier.Report verify(
            Path ackLog,
            int nasId,
            boolean byDevice,
            ExportedSessions exported,
            String where,
            String store,
            AckVerifier.SessionLookup cluster)
            throws Exception {
        Map<String, AckVerifier.Expected> expected = AckVerifier.lastAcknowledged(ackLog);
        EventKeys keys = new EventKeys();
        List<String> problems = new ArrayList<>();
        for (AckVerifier.Expected e : expected.values()) {
            AckVerifier.sessionKey(keys, nasId, byDevice, e);
            ExportedSessions.Stored s = exported.session(new UUID(keys.sessionHi(), keys.sessionLo()));
            if (s == null) {
                problems.add(e.name() + ": not in " + where);
            } else if (s.sessionSeconds() < e.sessionTime()) {
                problems.add(
                        e.name() + ": session_seconds " + s.sessionSeconds() + " < acknowledged " + e.sessionTime());
            } else if (e.status() == 2 && !s.stopped()) {
                problems.add(e.name() + ": acknowledged Stop, " + store + " has an active session");
            } else if (cluster != null) {
                AdminClient.Session replicated = cluster.session(keys.sessionHi(), keys.sessionLo());
                boolean stopped = replicated.status() == io.radiusward.protocol.SessionStatus.STOPPED;
                if (s.stopped() != stopped || s.sessionSeconds() != replicated.sessionTime()) {
                    problems.add(e.name() + ": " + store + " (" + (s.stopped() ? "stopped" : "active") + ", "
                            + s.sessionSeconds() + " s) differs from the cluster (" + replicated.status() + ", "
                            + replicated.sessionTime() + " s)");
                }
            }
        }
        return new AckVerifier.Report(expected.size(), problems);
    }

    /** The PostgreSQL sink's {@code accounting_session}: state 2 is stopped. */
    static ExportedSessions accountingSession(Connection db) throws SQLException {
        return new AccountingSessionTable(db);
    }

    /** One prepared query for the whole check; closed with the read-back, the connection by its owner. */
    private static final class AccountingSessionTable implements ExportedSessions {

        private final PreparedStatement query;

        AccountingSessionTable(Connection db) throws SQLException {
            query = db.prepareStatement("SELECT state, session_seconds FROM accounting_session WHERE session_key = ?");
        }

        @Override
        public Stored session(UUID sessionKey) throws SQLException {
            query.setObject(1, sessionKey);
            try (ResultSet rs = query.executeQuery()) {
                return rs.next() ? new Stored(rs.getInt(1) == 2, rs.getLong(2)) : null;
            }
        }

        @Override
        public void close() {
            try {
                query.close();
            } catch (SQLException ignored) {
                // closing a statement of a connection that is going away: nothing left to release
            }
        }
    }
}

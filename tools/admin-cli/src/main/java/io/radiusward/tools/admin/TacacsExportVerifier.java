/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.admin;

import io.radiusward.export.ExportedSessions;
import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;

/**
 * {@code radiusward admin verify-export --tacacs-ack-log}: every TACACS+ accounting record a load run ({@code radclient
 * tacacs load --ack-log}) saw acknowledged must be in the export, and none more than once (ADR 0070). A record that
 * was sent but never acknowledged may be there or not: the cluster can commit it after the device gave up. So for each
 * task and record type, the export holds at least the acknowledged records and at most the ones sent.
 */
public final class TacacsExportVerifier {

    /** The first line of {@code radclient tacacs load --ack-log} ({@code TacacsLoad.ACK_LOG_HEADER}). */
    static final String ACK_LOG_HEADER = "task_id,index,record,acked,attempt,latency_ms";

    private TacacsExportVerifier() {}

    /** What the load sent of one task: by record type, the records sent and the ones acknowledged (by index). */
    record Task(Map<String, TreeSet<Integer>> sent, Map<String, TreeSet<Integer>> acknowledged) {
        Task() {
            this(new HashMap<>(), new HashMap<>());
        }

        int sent(String type) {
            return sent.getOrDefault(type, new TreeSet<>()).size();
        }

        int acknowledged(String type) {
            return acknowledged.getOrDefault(type, new TreeSet<>()).size();
        }
    }

    /** The ack log's tasks in their order; memory grows with the records, not with the attempts. */
    static Map<String, Task> tasks(Path ackLog) throws IOException {
        Map<String, Task> tasks = new LinkedHashMap<>();
        try (BufferedReader reader = Files.newBufferedReader(ackLog, StandardCharsets.UTF_8)) {
            String header = reader.readLine();
            if (header == null) {
                return tasks; // an empty log: nothing was sent
            }
            if (!header.equals(ACK_LOG_HEADER)) {
                throw new IllegalArgumentException(ackLog + ": not an ack log of radclient tacacs load (its header is "
                        + ACK_LOG_HEADER + "); RADIUS ack logs go to --ack-log");
            }
            for (String line = reader.readLine(); line != null; line = reader.readLine()) {
                if (line.isBlank()) {
                    continue;
                }
                String[] f = line.split(",");
                Task t = tasks.computeIfAbsent(f[0], k -> new Task());
                int index = Integer.parseInt(f[1]);
                t.sent().computeIfAbsent(f[2], k -> new TreeSet<>()).add(index);
                if (f[3].equals("1")) {
                    t.acknowledged().computeIfAbsent(f[2], k -> new TreeSet<>()).add(index);
                }
            }
        }
        return tasks;
    }

    /**
     * @param where where a missing record was looked for, for the messages ("tacacs_accounting", "kafka sink x")
     * @return the acknowledged records in all, and every task whose records the export does not match
     */
    public static AckVerifier.Report verify(Path ackLog, int deviceId, ExportedSessions exported, String where)
            throws Exception {
        Map<String, Task> tasks = tasks(ackLog);
        List<String> problems = new ArrayList<>();
        int acknowledged = 0;
        for (Map.Entry<String, Task> e : tasks.entrySet()) {
            Task t = e.getValue();
            Map<String, Integer> stored = new HashMap<>();
            for (String type : exported.tacacsRecords(deviceId, e.getKey())) {
                stored.merge(type, 1, Integer::sum);
            }
            for (String type : new TreeSet<>(t.sent().keySet())) {
                int has = stored.getOrDefault(type, 0);
                acknowledged += t.acknowledged(type);
                if (has < t.acknowledged(type)) {
                    problems.add(e.getKey() + ": " + (t.acknowledged(type) - has) + " acknowledged " + type + " not in "
                            + where);
                } else if (has > t.sent(type)) {
                    problems.add(e.getKey() + ": " + has + " " + type + " in " + where + ", " + t.sent(type)
                            + " sent: stored more than once");
                }
            }
        }
        return new AckVerifier.Report(acknowledged, problems);
    }

    /** The PostgreSQL sink's {@code tacacs_accounting}: one row per record key. */
    static ExportedSessions tacacsAccounting(Connection db) throws SQLException {
        return new TacacsAccountingTable(db);
    }

    /** One prepared query for the whole check; closed with the read-back, the connection by its owner. */
    private static final class TacacsAccountingTable implements ExportedSessions {

        private final PreparedStatement query;

        TacacsAccountingTable(Connection db) throws SQLException {
            query = db.prepareStatement(
                    "SELECT record FROM tacacs_accounting WHERE device_id = ? AND task_id = ? ORDER BY log_position");
        }

        @Override
        public Stored session(java.util.UUID sessionKey) {
            throw new UnsupportedOperationException("sessions are read from accounting_session");
        }

        @Override
        public List<String> tacacsRecords(int deviceId, String taskId) throws SQLException {
            query.setInt(1, deviceId);
            query.setString(2, taskId);
            List<String> records = new ArrayList<>();
            try (ResultSet rs = query.executeQuery()) {
                while (rs.next()) {
                    records.add(rs.getString(1));
                }
            }
            return records;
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

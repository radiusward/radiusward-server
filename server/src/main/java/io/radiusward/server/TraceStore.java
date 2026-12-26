/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.management.PrometheusWriter;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Request traces kept in PostgreSQL beside the authentication log (ADR 0052, amended), read by whoever reads the log: a
 * bounded queue the workers offer finished traces to without waiting, written by the log's own writer thread, and
 * once an hour those older than the retention removed. A trace is for troubleshooting now, so it is kept a short
 * while.
 */
final class TraceStore {

    private static final Logger LOG = LogManager.getLogger(TraceStore.class);

    /** The traces table, created if missing, and the columns added to an older one. */
    static final String CREATE_TABLE = "CREATE TABLE IF NOT EXISTS %1$s (id bigserial PRIMARY KEY,"
            + " traced_at timestamptz NOT NULL, server_id integer NOT NULL, virtual_server text NOT NULL,"
            + " condition_id text, username text, calling_station_id text, nas text, decision text NOT NULL,"
            + " micros bigint NOT NULL, request text, steps jsonb NOT NULL, reply text);"
            + " CREATE INDEX IF NOT EXISTS %2$s_traced_at ON %1$s (traced_at);"
            + " CREATE INDEX IF NOT EXISTS %2$s_user ON %1$s (username, traced_at);"
            // an EAP conversation's rounds, read together (ADR 0052, amended): which conversation, which round
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS conversation text;"
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS round integer;"
            // RADIUS or TACACS+ (ADR 0070): a TACACS+ login or command authorization traced
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS protocol text NOT NULL DEFAULT 'radius';"
            + " CREATE INDEX IF NOT EXISTS %2$s_conversation ON %1$s (conversation) WHERE conversation IS NOT NULL";

    /** Traces waiting at most, and written in one batch at most. */
    static final int CAPACITY = 1_000;

    private final String url;
    private final Properties properties;
    private final int serverId;
    private final Duration retention;
    /** Built once from the table's name, which the configuration accepts only as an identifier. */
    private final String create;

    private final String insert;
    private final String delete;
    private final ArrayBlockingQueue<Tracer.Row> queue = new ArrayBlockingQueue<>(CAPACITY);
    private final AtomicLong dropped = new AtomicLong();
    private final AtomicLong written = new AtomicLong();
    /** The writer thread's own. */
    private boolean ready;

    private long sweptAt;

    TraceStore(String url, Properties properties, int serverId, String table, Duration retention) {
        this.url = url;
        this.properties = properties;
        this.serverId = serverId;
        this.retention = retention;
        this.create = CREATE_TABLE.formatted(table, table.replace('.', '_'));
        this.insert = "INSERT INTO " + table + " (traced_at, server_id, virtual_server, condition_id, username,"
                + " calling_station_id, nas, decision, micros, request, steps, reply, conversation, round, protocol)"
                + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?, ?, ?)";
        this.delete = "DELETE FROM " + table + " WHERE traced_at < ?";
    }

    /** Offers a finished trace; {@code false} (and counted) when the queue is full: tracing never waits. */
    boolean offer(Tracer.Row row) {
        if (queue.offer(row)) {
            return true;
        }
        dropped.incrementAndGet();
        return false;
    }

    /** The waiting traces into their table, and once an hour those older than the retention out of it. */
    void write() {
        List<Tracer.Row> batch = new ArrayList<>();
        queue.drainTo(batch, CAPACITY);
        long now = System.currentTimeMillis();
        boolean sweep = now - sweptAt > 3_600_000L;
        if (batch.isEmpty() && !(sweep && ready)) {
            return;
        }
        try (Connection c = DriverManager.getConnection(url, properties)) {
            if (!ready) {
                try (Statement s = c.createStatement()) {
                    s.execute(create);
                }
                ready = true;
            }
            if (!batch.isEmpty()) {
                insert(c, batch);
                written.addAndGet(batch.size());
            }
            if (sweep) {
                try (PreparedStatement s = c.prepareStatement(delete)) {
                    s.setTimestamp(1, Timestamp.from(Instant.ofEpochMilli(now).minus(retention)));
                    s.executeUpdate();
                }
                sweptAt = now;
            }
        } catch (SQLException e) {
            dropped.addAndGet(batch.size());
            LOG.warn("auth log: the database failed, {} traces lost: {}", batch.size(), e.toString());
        }
    }

    private void insert(Connection c, List<Tracer.Row> batch) throws SQLException {
        try (PreparedStatement s = c.prepareStatement(insert)) {
            for (Tracer.Row r : batch) {
                s.setTimestamp(1, Timestamp.from(r.time()));
                s.setInt(2, serverId);
                s.setString(3, r.virtualServer());
                s.setString(4, r.conditionId());
                s.setString(5, r.user());
                s.setString(6, r.station());
                s.setString(7, r.nas());
                s.setString(8, r.decision());
                s.setLong(9, r.micros());
                s.setString(10, r.request());
                s.setString(11, r.steps());
                s.setString(12, r.reply());
                s.setString(13, r.conversation());
                if (r.conversation() == null) {
                    s.setNull(14, Types.INTEGER);
                } else {
                    s.setInt(14, r.round());
                }
                s.setString(15, r.protocol());
                s.addBatch();
            }
            s.executeBatch();
        }
    }

    long dropped() {
        return dropped.get();
    }

    void writeMetrics(PrometheusWriter w, String radiusServer) {
        w.counter("radiusward_server_trace_rows_total", "Request traces kept in the database (ADR 0052)");
        w.sample(written.get(), "server", radiusServer, "result", "written");
        w.sample(dropped.get(), "server", radiusServer, "result", "dropped");
    }
}

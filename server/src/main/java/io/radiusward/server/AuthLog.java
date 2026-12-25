/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.common.management.JsonWriter;
import io.radiusward.common.management.PrometheusWriter;
import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The authentication log (ADR 0058): every Access-Accept and Access-Reject decided by this RADIUS server — time, NAS entry,
 * user, Calling-Station-Id, result and, for a reject, its cause — written by a thread of its own to daily JSON-lines
 * files ({@code auth.log.dir}) and/or a PostgreSQL table ({@code auth.log.sql.*}). Workers only offer an entry to a
 * bounded queue: when it is full, or the database fails, entries are dropped and counted, never waited for. Passwords
 * are never logged.
 */
final class AuthLog implements AutoCloseable {

    private static final Logger LOG = LogManager.getLogger(AuthLog.class);

    /** One decision; {@code virtualServer} is the one the request arrived on (ADR 0074, V4). */
    record Entry(
            Instant time,
            String virtualServer,
            String nas,
            String user,
            String station,
            boolean accepted,
            String reason,
            String protocol,
            String command,
            String method,
            String nasPortType,
            String store,
            String groups,
            String replySummary,
            Boolean oneTimeCode,
            String nasPortId,
            String calledStation) {

        /** An entry without where the device connected (NAS-Port-Id, Called-Station-Id). */
        Entry(
                Instant time,
                String virtualServer,
                String nas,
                String user,
                String station,
                boolean accepted,
                String reason,
                String protocol,
                String command,
                String method,
                String nasPortType,
                String store,
                String groups,
                String replySummary,
                Boolean oneTimeCode) {
            this(
                    time,
                    virtualServer,
                    nas,
                    user,
                    station,
                    accepted,
                    reason,
                    protocol,
                    command,
                    method,
                    nasPortType,
                    store,
                    groups,
                    replySummary,
                    oneTimeCode,
                    null,
                    null);
        }

        /** An entry without whether a one-time code was given. */
        Entry(
                Instant time,
                String virtualServer,
                String nas,
                String user,
                String station,
                boolean accepted,
                String reason,
                String protocol,
                String command,
                String method,
                String nasPortType,
                String store,
                String groups,
                String replySummary) {
            this(
                    time,
                    virtualServer,
                    nas,
                    user,
                    station,
                    accepted,
                    reason,
                    protocol,
                    command,
                    method,
                    nasPortType,
                    store,
                    groups,
                    replySummary,
                    null);
        }

        /** An entry without what decided it. */
        Entry(
                Instant time,
                String virtualServer,
                String nas,
                String user,
                String station,
                boolean accepted,
                String reason,
                String protocol,
                String command,
                String method,
                String nasPortType) {
            this(
                    time,
                    virtualServer,
                    nas,
                    user,
                    station,
                    accepted,
                    reason,
                    protocol,
                    command,
                    method,
                    nasPortType,
                    null,
                    null,
                    null,
                    null);
        }

        /** An entry without its method and NAS-Port-Type. */
        Entry(
                Instant time,
                String virtualServer,
                String nas,
                String user,
                String station,
                boolean accepted,
                String reason,
                String protocol,
                String command) {
            this(time, virtualServer, nas, user, station, accepted, reason, protocol, command, null, null);
        }

        /** A RADIUS login of virtual server {@code virtualServer}. */
        Entry(
                Instant time,
                String virtualServer,
                String nas,
                String user,
                String station,
                boolean accepted,
                String reason) {
            this(time, virtualServer, nas, user, station, accepted, reason, RADIUS, null);
        }

        /** An entry of {@code default}, as before virtual servers. */
        Entry(Instant time, String nas, String user, String station, boolean accepted, String reason) {
            this(time, VirtualServers.DEFAULT, nas, user, station, accepted, reason);
        }
    }

    /** {@code protocol}: a RADIUS login (Access-Request). */
    static final String RADIUS = "radius";

    /**
     * {@code protocol}: TACACS+, a login (decided as an Access-Request; {@code command} null) or an authorization
     * ({@code command} the command line, or {@code shell} for a shell's start).
     */
    static final String TACACS = "tacacs";

    /**
     * The table, and on one from before virtual servers the column (its rows were {@code default}'s), in one call. The
     * name is {@code auth.log.sql.table}, checked against a plain identifier pattern when the log is configured.
     */
    static final String CREATE_TABLE = "CREATE TABLE IF NOT EXISTS %1$s (id bigserial PRIMARY KEY,"
            + " authdate timestamptz NOT NULL, nas text NOT NULL, username text, calling_station_id text,"
            + " reply text NOT NULL, reason text, virtual_server text NOT NULL DEFAULT 'default',"
            + " protocol text NOT NULL DEFAULT 'radius', command text, server_id integer, method text,"
            + " nas_port_type text, store text, groups text, reply_summary text, one_time_code boolean, nas_port_id text,"
            + " called_station_id text);"
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS virtual_server text NOT NULL DEFAULT 'default';"
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS protocol text NOT NULL DEFAULT 'radius';"
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS command text;"
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS server_id integer;"
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS method text;"
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS nas_port_type text;"
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS store text;"
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS groups text;"
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS reply_summary text;"
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS one_time_code boolean;"
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS nas_port_id text;"
            + " ALTER TABLE %1$s ADD COLUMN IF NOT EXISTS called_station_id text;"
            + " CREATE INDEX IF NOT EXISTS %2$s_authdate ON %1$s (authdate)";

    private final int serverId;

    /**
     * The INSERT, built once from {@code auth.log.sql.table}, which {@link #from} accepts only as a plain identifier
     * ({@code [schema.]name}): no value of an entry is ever part of the statement's text.
     */
    private final String insert;

    /** The table's CREATE and column additions, built once like {@link #insert}. */
    private final String create;

    private final ArrayBlockingQueue<Entry> queue;
    private final Path dir;
    private final String url;
    private final Properties properties;
    private final String table;
    private final Thread writer;
    private final AtomicLong written = new AtomicLong();
    private final AtomicLong dropped = new AtomicLong();
    private final AtomicLong failed = new AtomicLong();
    private volatile boolean running = true;
    private boolean tableReady;

    // ---- traces (ADR 0052, amended): kept beside the log, read by whoever reads the log
    // ------------------------------

    /** The traces table, created if missing; a trace is for troubleshooting now, so it is kept a short while. */
    static final String CREATE_TRACES = "CREATE TABLE IF NOT EXISTS %1$s (id bigserial PRIMARY KEY,"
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

    private final ArrayBlockingQueue<Tracer.Row> traces = new ArrayBlockingQueue<>(1_000);
    private final AtomicLong tracesDropped = new AtomicLong();
    private final AtomicLong tracesWritten = new AtomicLong();
    private java.time.Duration traceRetention = java.time.Duration.ofDays(7);
    private boolean tracesReady;
    private long tracesSweptAt;

    /** Keeps traces in {@code table} for {@code retention}; only with a database ({@code auth.log.sql.url}). */
    void traces(String table, java.time.Duration retention) {
        this.traceRetention = retention;
        tracesStatements(table);
    }

    /** The traces table's statements, built once from its name, which {@link #from} accepts only as an identifier. */
    private String tracesCreate;

    private String tracesInsert;
    private String tracesDelete;

    {
        tracesStatements("auth_trace"); // until from() names the table
    }

    private void tracesStatements(String table) {
        tracesCreate = CREATE_TRACES.formatted(table, table.replace('.', '_'));
        tracesInsert = "INSERT INTO " + table + " (traced_at, server_id, virtual_server, condition_id, username,"
                + " calling_station_id, nas, decision, micros, request, steps, reply, conversation, round, protocol)"
                + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?::jsonb, ?, ?, ?, ?)";
        tracesDelete = "DELETE FROM " + table + " WHERE traced_at < ?";
    }

    /** Whether traces can be kept: the log writes to a database. */
    boolean keepsTraces() {
        return url != null;
    }

    /** Offers a finished trace; {@code false} (and counted) when the queue is full: tracing never waits. */
    boolean trace(Tracer.Row row) {
        if (url == null) {
            return false;
        }
        if (traces.offer(row)) {
            return true;
        }
        tracesDropped.incrementAndGet();
        return false;
    }

    long tracesDropped() {
        return tracesDropped.get();
    }

    /** The waiting traces into their table, and once an hour those older than the retention out of it. */
    private void writeTraces() {
        List<Tracer.Row> batch = new ArrayList<>();
        traces.drainTo(batch, 1_000);
        long now = System.currentTimeMillis();
        boolean sweep = now - tracesSweptAt > 3_600_000L;
        if (batch.isEmpty() && !(sweep && tracesReady)) {
            return;
        }
        try (Connection c = DriverManager.getConnection(url, properties)) {
            if (!tracesReady) {
                try (Statement s = c.createStatement()) {
                    s.execute(tracesCreate);
                }
                tracesReady = true;
            }
            if (!batch.isEmpty()) {
                try (PreparedStatement s = c.prepareStatement(tracesInsert)) {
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
                            s.setNull(14, java.sql.Types.INTEGER);
                        } else {
                            s.setInt(14, r.round());
                        }
                        s.setString(15, r.protocol());
                        s.addBatch();
                    }
                    s.executeBatch();
                }
                tracesWritten.addAndGet(batch.size());
            }
            if (sweep) {
                try (PreparedStatement s = c.prepareStatement(tracesDelete)) {
                    s.setTimestamp(
                            1,
                            Timestamp.from(java.time.Instant.ofEpochMilli(now).minus(traceRetention)));
                    s.executeUpdate();
                }
                tracesSweptAt = now;
            }
        } catch (SQLException e) {
            tracesDropped.addAndGet(batch.size());
            LOG.warn("auth log: the database failed, {} traces lost: {}", batch.size(), e.toString());
        }
    }

    AuthLog(int capacity, Path dir, String url, Properties properties, String table) {
        this(capacity, dir, url, properties, table, 0);
    }

    /** @param serverId this RADIUS server's {@code server.id}, written with each entry: which server answered */
    AuthLog(int capacity, Path dir, String url, Properties properties, String table, int serverId) {
        this.serverId = serverId;
        this.create = CREATE_TABLE.formatted(table, table.replace('.', '_'));
        this.insert = "INSERT INTO " + table + " (authdate, nas, username, calling_station_id, reply, reason,"
                + " virtual_server, protocol, command, server_id, method, nas_port_type, store, groups, reply_summary, one_time_code,"
                + " nas_port_id, called_station_id)"
                + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
        this.queue = new ArrayBlockingQueue<>(capacity);
        this.dir = dir;
        this.url = url;
        this.properties = properties;
        this.table = table;
        this.writer = new Thread(this::run, "auth-log");
        writer.setDaemon(true);
        writer.start();
    }

    /** {@code auth.log.*}; {@code null} without {@code auth.log.dir} or {@code auth.log.sql.url}. */
    static AuthLog from(Config config) {
        Path dir = config.optionalPath("auth.log.dir");
        String url = config.string("auth.log.sql.url", "").trim();
        if (dir == null && url.isEmpty()) {
            return null;
        }
        String table = config.string("auth.log.sql.table", "auth_log").trim();
        if (!table.matches("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)?")) {
            throw new ConfigException("auth.log.sql.table: a table name ([schema.]name)");
        }
        int capacity = config.atLeast("auth.log.queue", 10_000, 1);
        Properties properties = new Properties();
        properties.setProperty("user", config.string("auth.log.sql.user", ""));
        properties.setProperty("password", config.string("auth.log.sql.password", ""));
        AuthLog log = new AuthLog(
                capacity, dir, url.isEmpty() ? null : url, properties, table, config.integer("server.id", 1));
        String traceTable =
                config.string("auth.log.sql.trace.table", "auth_trace").trim();
        if (!traceTable.matches("[A-Za-z_][A-Za-z0-9_]*(\\.[A-Za-z_][A-Za-z0-9_]*)?")) {
            throw new ConfigException("auth.log.sql.trace.table: a table name ([schema.]name)");
        }
        java.time.Duration retention = config.positive("trace.retention", java.time.Duration.ofDays(7));
        if (retention.compareTo(java.time.Duration.ofHours(1)) < 0) {
            throw new ConfigException("trace.retention: at least 1h");
        }
        log.traces(traceTable, retention);
        return log;
    }

    /** Offers an entry; {@code false} (and counted) if the queue is full. */
    boolean record(Entry entry) {
        if (queue.offer(entry)) {
            return true;
        }
        dropped.incrementAndGet();
        return false;
    }

    private void run() {
        List<Entry> batch = new ArrayList<>();
        while (running || !queue.isEmpty()) {
            try {
                Entry first = queue.poll(200, TimeUnit.MILLISECONDS);
                if (url != null) {
                    writeTraces(); // on the same thread: one writer, never on a worker
                }
                if (first == null) {
                    continue;
                }
                batch.add(first);
                queue.drainTo(batch, 999);
                write(batch);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            } finally {
                batch.clear();
            }
        }
        if (url != null) {
            writeTraces(); // those finished while the last entries were written
        }
    }

    private void write(List<Entry> batch) {
        boolean ok = true;
        if (dir != null) {
            ok &= toFiles(batch);
        }
        if (url != null) {
            ok &= toDatabase(batch);
        }
        (ok ? written : failed).addAndGet(batch.size());
    }

    private boolean toFiles(List<Entry> batch) {
        try {
            Files.createDirectories(dir);
            LocalDate day = null;
            Writer out = null;
            try {
                for (Entry e : batch) {
                    LocalDate d = e.time().atZone(ZoneOffset.UTC).toLocalDate();
                    if (!d.equals(day)) {
                        if (out != null) {
                            out.close();
                        }
                        day = d;
                        out = Files.newBufferedWriter(
                                dir.resolve("auth-" + d + ".jsonl"),
                                StandardCharsets.UTF_8,
                                StandardOpenOption.CREATE,
                                StandardOpenOption.APPEND);
                    }
                    out.write(json(e));
                    out.write('\n');
                }
            } finally {
                if (out != null) {
                    out.close();
                }
            }
            return true;
        } catch (IOException e) {
            LOG.warn("auth log: writing to {} failed, {} entries lost: {}", dir, batch.size(), e.toString());
            return false;
        }
    }

    private boolean toDatabase(List<Entry> batch) {
        try (Connection c = DriverManager.getConnection(url, properties)) {
            if (!tableReady) {
                try (Statement s = c.createStatement()) {
                    s.execute(create);
                }
                tableReady = true;
            }
            try (PreparedStatement s = c.prepareStatement(insert)) {
                for (Entry e : batch) {
                    s.setTimestamp(1, Timestamp.from(e.time()));
                    s.setString(2, e.nas());
                    s.setString(3, e.user());
                    s.setString(4, e.station());
                    s.setString(5, e.accepted() ? "Access-Accept" : "Access-Reject");
                    s.setString(6, e.reason());
                    s.setString(7, e.virtualServer());
                    s.setString(8, e.protocol());
                    s.setString(9, e.command());
                    s.setInt(10, serverId);
                    s.setString(11, e.method());
                    s.setString(12, e.nasPortType());
                    s.setString(13, e.store());
                    s.setString(14, e.groups());
                    s.setString(15, e.replySummary());
                    if (e.oneTimeCode() == null) {
                        s.setNull(16, java.sql.Types.BOOLEAN);
                    } else {
                        s.setBoolean(16, e.oneTimeCode());
                    }
                    s.setString(17, e.nasPortId());
                    s.setString(18, e.calledStation());
                    s.addBatch();
                }
                s.executeBatch();
            }
            return true;
        } catch (SQLException e) {
            LOG.warn("auth log: the database failed, {} entries lost: {}", batch.size(), e.toString());
            return false;
        }
    }

    static String json(Entry e) {
        JsonWriter json = new JsonWriter().field("time", e.time().toString());
        if (!VirtualServers.DEFAULT.equals(e.virtualServer())) { // default's lines as before virtual servers
            json.field("virtualServer", e.virtualServer());
        }
        json.field("nas", e.nas())
                .field("user", e.user())
                .field("station", e.station())
                .field("result", e.accepted() ? "accept" : "reject");
        if (e.reason() != null) {
            json.field("reason", e.reason());
        }
        if (e.method() != null) {
            json.field("method", e.method());
        }
        if (e.nasPortType() != null) {
            json.field("nasPortType", e.nasPortType());
        }
        if (e.store() != null) {
            json.field("store", e.store());
        }
        if (e.groups() != null) {
            json.field("groups", e.groups());
        }
        if (e.replySummary() != null) {
            json.field("replySummary", e.replySummary());
        }
        if (e.oneTimeCode() != null) {
            json.field("oneTimeCode", e.oneTimeCode().booleanValue());
        }
        if (e.nasPortId() != null) {
            json.field("nasPortId", e.nasPortId());
        }
        if (e.calledStation() != null) {
            json.field("calledStation", e.calledStation());
        }
        if (!RADIUS.equals(e.protocol())) { // RADIUS lines as before
            json.field("protocol", e.protocol());
            if (e.command() != null) {
                json.field("command", e.command());
            }
        }
        return json.finish();
    }

    long written() {
        return written.get();
    }

    long dropped() {
        return dropped.get();
    }

    long failed() {
        return failed.get();
    }

    void writeMetrics(PrometheusWriter w, String radiusServer) {
        w.counter("radiusward_server_auth_log_entries_total", "Authentication log entries (ADR 0058)");
        w.sample(written(), "server", radiusServer, "result", "written");
        w.sample(dropped(), "server", radiusServer, "result", "dropped");
        w.sample(failed(), "server", radiusServer, "result", "failed");
        if (url != null) {
            w.counter("radiusward_server_trace_rows_total", "Request traces kept in the database (ADR 0052)");
            w.sample(tracesWritten.get(), "server", radiusServer, "result", "written");
            w.sample(tracesDropped.get(), "server", radiusServer, "result", "dropped");
        }
    }

    /** Writes what is queued, then stops. */
    @Override
    public void close() {
        running = false;
        try {
            writer.join(5_000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}

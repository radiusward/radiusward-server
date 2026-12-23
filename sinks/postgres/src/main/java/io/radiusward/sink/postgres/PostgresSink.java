/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.postgres;

import io.radiusward.export.AccountingSink;
import io.radiusward.export.Attributes;
import io.radiusward.export.Batch;
import io.radiusward.export.ExportEvent;
import io.radiusward.export.FencedException;
import io.radiusward.export.SessionSnapshot;
import io.radiusward.export.SinkContext;
import io.radiusward.export.SqlMigrations;
import io.radiusward.export.StorageMode;
import io.radiusward.export.TacacsRecord;
import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Savepoint;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import org.postgresql.PGConnection;
import org.postgresql.copy.CopyIn;
import org.postgresql.copy.CopyManager;

/**
 * PostgreSQL sink (ADR 0018). One transaction per batch:
 *
 * <ol>
 *   <li>lock this sink's row in {@code sink_checkpoint}; a newer epoch there means another exporter owns the
 *       sink: roll back, {@link FencedException};
 *   <li>{@code COPY} the events and the session snapshots into temporary staging tables;
 *   <li>{@code INSERT … ON CONFLICT DO NOTHING} into {@code accounting_event} (insert if absent);
 *   <li>{@code INSERT … ON CONFLICT DO UPDATE … WHERE projection_version <} into {@code accounting_session}
 *       (update only if newer; values a closure does not know are kept);
 *   <li>TACACS+ accounting records into {@code tacacs_accounting} in every mode (insert if absent by their record
 *       key, ADR 0070);
 *   <li>store position and epoch in {@code sink_checkpoint}; commit.
 * </ol>
 *
 * <p>A batch with a data error is written again row by row under savepoints; rows that still fail go to
 * {@code quarantine}. Settings: {@code url} (required), {@code user}, {@code password}, {@code mode},
 * {@code attributes} ({@code json} | {@code raw} | {@code none}), {@code schema.manage}, {@code events.retention}
 * (default {@code 90d}, {@code 0} keeps everything), {@code sessions.retention} (closed sessions, default
 * {@code 0}: keep), {@code tacacs.retention} (TACACS+ records, default {@code 90d}, {@code 0} keeps everything),
 * {@code radacct.view} ({@code true} creates a FreeRADIUS-compatible view).
 */
public final class PostgresSink implements AccountingSink {

    private static final String MIGRATIONS = "io/radiusward/sink/postgres/migrations";
    private static final DateTimeFormatter PARTITION = DateTimeFormatter.ofPattern("yyyyMMdd");
    private static final long HOUSEKEEPING_INTERVAL_MS = 3_600_000;

    private SinkContext context;
    private Attributes attributes;
    private Connection connection;
    private CopyManager copy;
    private boolean events;
    private String attributeMode;
    private Duration eventsRetention;
    private Duration sessionsRetention;
    private Duration tacacsRetention;
    private final Set<LocalDate> partitions = new HashSet<>();
    /** The COPY text of the batch being written, its buffer reused from batch to batch. */
    private final CopyText text = new CopyText();
    /** The attribute JSON of one event at a time, reused. */
    private final io.radiusward.export.JsonBytes json = new io.radiusward.export.JsonBytes();

    private long nextHousekeepingMs;

    @Override
    public void open(SinkContext context) throws SQLException {
        this.context = context;
        this.attributes = context.attributes();
        this.events = context.mode() == StorageMode.SESSIONS_AND_EVENTS;
        this.attributeMode = context.setting("attributes", "json").toLowerCase(Locale.ROOT);
        if (!List.of("json", "jsonb", "raw", "none").contains(attributeMode)) {
            throw new IllegalArgumentException("sink." + context.name() + ".attributes: expected json, raw or none");
        }
        this.eventsRetention = context.duration("events.retention", "90d", null);
        this.sessionsRetention = context.duration("sessions.retention", "0", null);
        this.tacacsRetention = context.duration("tacacs.retention", "90d", null);
        Properties props = new Properties();
        if (context.settings().containsKey("user")) {
            props.setProperty("user", context.settings().get("user"));
        }
        if (context.settings().containsKey("password")) {
            props.setProperty("password", context.settings().get("password"));
        }
        props.setProperty("ApplicationName", "radiusward-exporter-" + context.name());
        // fail fast when the database is unreachable (the exporter retries with backoff); settings in the URL win
        props.setProperty("connectTimeout", context.setting("connect.timeout.seconds", "5"));
        props.setProperty("socketTimeout", context.setting("socket.timeout.seconds", "120"));
        connection = DriverManager.getConnection(context.required("url"), props);
        SqlMigrations.Manage manage = SqlMigrations.Manage.parse(context.setting("schema.manage", "auto"));
        SqlMigrations.apply(
                connection, migrations(), manage, "SELECT pg_advisory_lock(7101)", "SELECT pg_advisory_unlock(7101)");
        connection.setAutoCommit(false);
        try (Statement st = connection.createStatement()) {
            st.execute(
                    "CREATE TEMP TABLE IF NOT EXISTS staging_session (LIKE accounting_session) ON COMMIT DELETE ROWS");
            st.execute("CREATE TEMP TABLE IF NOT EXISTS staging_event (LIKE accounting_event) ON COMMIT DELETE ROWS");
            if (context.bool("radacct.view", false) && manage != SqlMigrations.Manage.NONE) {
                st.execute(RADACCT_VIEW);
            }
        }
        recordSettings();
        connection.commit();
        copy = connection.unwrap(PGConnection.class).getCopyAPI();
        partitions.clear();
        nextHousekeepingMs = 0;
    }

    /**
     * Writes what this sink keeps and for how long to {@code sink_settings} (V9), for readers of its database: the
     * console says "records kept 90 days" from it. Skipped where the table is not there (a schema this sink does not
     * manage, {@code schema.manage = none}).
     */
    private void recordSettings() throws SQLException {
        try (Statement st = connection.createStatement();
                java.sql.ResultSet r = st.executeQuery("SELECT to_regclass('sink_settings') IS NOT NULL")) {
            if (!r.next() || !r.getBoolean(1)) {
                return; // readers then say nothing of its retention
            }
        }
        try (PreparedStatement ps = connection.prepareStatement("INSERT INTO sink_settings (sink, mode,"
                + " events_retention_seconds, sessions_retention_seconds, tacacs_retention_seconds, updated_at)"
                + " VALUES (?, ?, ?, ?, ?, now()) ON CONFLICT (sink) DO UPDATE SET mode = EXCLUDED.mode,"
                + " events_retention_seconds = EXCLUDED.events_retention_seconds, sessions_retention_seconds ="
                + " EXCLUDED.sessions_retention_seconds, tacacs_retention_seconds = EXCLUDED.tacacs_retention_seconds,"
                + " updated_at = now()")) {
            ps.setString(1, context.name());
            ps.setString(2, events ? "sessions+events" : "sessions");
            ps.setLong(3, eventsRetention.toSeconds());
            ps.setLong(4, sessionsRetention.toSeconds());
            ps.setLong(5, tacacsRetention.toSeconds());
            ps.executeUpdate();
        }
    }

    /** The schema migrations of this sink (for {@code radiusward admin export-schema}). */
    public static List<SqlMigrations.Migration> migrations() {
        return SqlMigrations.load(PostgresSink.class.getClassLoader(), MIGRATIONS);
    }

    @Override
    public CheckpointStyle checkpointStyle() {
        return CheckpointStyle.TRANSACTIONAL;
    }

    @Override
    public long storedPosition() throws SQLException {
        try (PreparedStatement ps =
                connection.prepareStatement("SELECT position FROM sink_checkpoint WHERE sink = ?")) {
            ps.setString(1, context.name());
            try (ResultSet rs = ps.executeQuery()) {
                long position = rs.next() ? rs.getLong(1) : -1;
                connection.commit();
                return position;
            }
        }
    }

    @Override
    public void write(Batch batch) throws SQLException, IOException, FencedException {
        try {
            fence(batch.epoch());
            List<ExportEvent> rows = events ? batch.events() : List.of();
            try {
                writeRows(rows, batch.sessions());
                writeTacacs(batch.tacacs());
            } catch (SQLException e) {
                if (!dataError(e)) {
                    throw e;
                }
                rollback();
                fence(batch.epoch());
                writeRowByRow(rows, batch.sessions(), batch.toPosition());
                writeTacacsRowByRow(batch.tacacs());
            }
            checkpoint(batch);
            connection.commit();
        } catch (SQLException | IOException | FencedException | RuntimeException e) {
            try {
                rollback();
            } catch (SQLException ignored) {
                // the connection is probably gone; the exporter reopens the sink
            }
            throw e;
        }
        housekeeping();
    }

    /**
     * Rolls back and forgets which partitions exist: partitions created in the rolled-back transaction are gone
     * (they are created again with {@code IF NOT EXISTS} on the next write).
     */
    private void rollback() throws SQLException {
        partitions.clear();
        connection.rollback();
    }

    private void fence(long epoch) throws SQLException, FencedException {
        try (PreparedStatement ps =
                connection.prepareStatement("SELECT epoch FROM sink_checkpoint WHERE sink = ? FOR UPDATE")) {
            ps.setString(1, context.name());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next() && rs.getLong(1) > epoch) {
                    throw new FencedException(
                            "sink_checkpoint has epoch " + rs.getLong(1) + ", this exporter has " + epoch);
                }
            }
        }
    }

    private void writeRows(List<ExportEvent> rows, List<SessionSnapshot> sessions) throws SQLException, IOException {
        if (!rows.isEmpty()) {
            ensurePartitions(rows);
            copyIn("COPY staging_event FROM STDIN", eventText(rows));
            try (Statement st = connection.createStatement()) {
                st.executeUpdate(INSERT_EVENTS);
            }
        }
        if (!sessions.isEmpty()) {
            copyIn("COPY staging_session FROM STDIN", sessionText(sessions));
            try (Statement st = connection.createStatement()) {
                st.executeUpdate(UPSERT_SESSIONS);
            }
        }
    }

    /** COPY of rows already written as UTF-8: the driver sends the bytes as they are (ADR 0071). */
    private void copyIn(String sql, CopyText rows) throws SQLException {
        CopyIn in = copy.copyIn(sql);
        try {
            in.writeToCopy(rows.bytes(), 0, rows.length());
            in.endCopy();
        } finally {
            if (in.isActive()) {
                in.cancelCopy();
            }
        }
    }

    /** After a data error: each row on its own savepoint; failures go to quarantine. */
    private void writeRowByRow(List<ExportEvent> rows, List<SessionSnapshot> sessions, long position)
            throws SQLException, IOException {
        ensurePartitions(rows);
        for (ExportEvent e : rows) {
            Savepoint sp = connection.setSavepoint();
            try {
                writeRows(List.of(e), List.of());
                connection.releaseSavepoint(sp);
            } catch (SQLException ex) {
                connection.rollback(sp);
                quarantine(e.logPosition(), ex.getMessage(), "event " + e.eventId());
            }
        }
        for (SessionSnapshot s : sessions) {
            Savepoint sp = connection.setSavepoint();
            try {
                writeRows(List.of(), List.of(s));
                connection.releaseSavepoint(sp);
            } catch (SQLException ex) {
                connection.rollback(sp);
                quarantine(s.projectionVersion(), ex.getMessage(), "session " + s.sessionKey());
            }
        }
    }

    /**
     * TACACS+ accounting records (ADR 0070), in every storage mode: inserted if absent by their record key, so a record
     * a device sent again, even long after, is kept once.
     */
    private void writeTacacs(List<TacacsRecord> records) throws SQLException {
        if (records.isEmpty()) {
            return;
        }
        try (PreparedStatement ps = connection.prepareStatement(INSERT_TACACS)) {
            for (TacacsRecord r : records) {
                ps.setObject(1, r.eventId());
                ps.setLong(2, r.logPosition());
                ps.setTimestamp(3, new java.sql.Timestamp(r.commitTime()));
                ps.setInt(4, r.deviceId());
                ps.setInt(5, r.serverId());
                ps.setString(6, r.type());
                ps.setShort(7, (short) r.flags());
                ps.setString(8, emptyAsNull(r.user()));
                ps.setString(9, emptyAsNull(r.port()));
                ps.setString(10, emptyAsNull(r.remoteAddress()));
                ps.setShort(11, (short) r.privilegeLevel());
                ps.setShort(12, (short) r.authenMethod());
                ps.setShort(13, (short) r.authenType());
                ps.setShort(14, (short) r.authenService());
                ps.setString(15, r.argument("task_id"));
                ps.setString(16, r.argument("service"));
                ps.setString(17, r.argument("cmd"));
                ps.setArray(18, connection.createArrayOf("text", r.arguments().toArray()));
                ps.setString(19, r.virtualServer());
                ps.addBatch();
            }
            ps.executeBatch();
        }
    }

    /** After a data error: each TACACS+ record on its own savepoint; failures go to quarantine. */
    private void writeTacacsRowByRow(List<TacacsRecord> records) throws SQLException {
        for (TacacsRecord r : records) {
            Savepoint sp = connection.setSavepoint();
            try {
                writeTacacs(List.of(r));
                connection.releaseSavepoint(sp);
            } catch (SQLException ex) {
                connection.rollback(sp);
                quarantine(r.logPosition(), ex.getMessage(), "tacacs " + r.eventId());
            }
        }
    }

    private static String emptyAsNull(String s) {
        return s == null || s.isEmpty() ? null : s;
    }

    private void quarantine(long position, String reason, String payload) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement(
                "INSERT INTO quarantine (sink, log_position, reason, payload) VALUES (?, ?, ?, ?)")) {
            ps.setString(1, context.name());
            ps.setLong(2, position);
            // the database's message may quote the refused value, NUL bytes included, which text cannot hold either
            ps.setString(3, reason == null ? null : reason.replace('\0', '?'));
            ps.setString(4, payload.replace('\0', '?'));
            ps.executeUpdate();
        }
    }

    private void checkpoint(Batch batch) throws SQLException {
        try (PreparedStatement ps = connection.prepareStatement("""
                INSERT INTO sink_checkpoint (sink, position, epoch, updated_at) VALUES (?, ?, ?, now())
                ON CONFLICT (sink) DO UPDATE
                SET position = EXCLUDED.position, epoch = EXCLUDED.epoch, updated_at = now()
                WHERE sink_checkpoint.epoch <= EXCLUDED.epoch""")) {
            ps.setString(1, context.name());
            ps.setLong(2, batch.toPosition());
            ps.setLong(3, batch.epoch());
            if (ps.executeUpdate() != 1) {
                throw new SQLException("sink_checkpoint not updated (fenced)");
            }
        }
    }

    private static boolean dataError(SQLException e) {
        return e.getSQLState() != null && e.getSQLState().startsWith("22");
    }

    private void ensurePartitions(List<ExportEvent> rows) throws SQLException {
        for (ExportEvent e : rows) {
            LocalDate day = day(e.commitTime());
            if (!partitions.contains(day)) {
                createPartition(day);
            }
        }
    }

    private void createPartition(LocalDate day) throws SQLException {
        try (Statement st = connection.createStatement()) {
            st.execute("CREATE TABLE IF NOT EXISTS accounting_event_" + PARTITION.format(day)
                    + " PARTITION OF accounting_event FOR VALUES FROM ('" + day + "') TO ('" + day.plusDays(1) + "')");
        }
        partitions.add(day);
    }

    /** Hourly: partitions ahead, expired event partitions and closed sessions removed. */
    private void housekeeping() throws SQLException {
        long now = System.currentTimeMillis();
        if (now < nextHousekeepingMs) {
            return;
        }
        nextHousekeepingMs = now + HOUSEKEEPING_INTERVAL_MS;
        if (events) {
            LocalDate today = day(now);
            for (int d = 0; d <= 2; d++) {
                if (!partitions.contains(today.plusDays(d))) {
                    createPartition(today.plusDays(d));
                }
            }
            connection.commit();
            if (!eventsRetention.isZero()) {
                dropPartitionsBefore(day(now - eventsRetention.toMillis()));
            }
        }
        if (!tacacsRetention.isZero()) {
            try (PreparedStatement ps = connection.prepareStatement("""
                    DELETE FROM tacacs_accounting WHERE event_id IN (
                        SELECT event_id FROM tacacs_accounting WHERE committed_at < ? LIMIT 10000)""")) {
                ps.setTimestamp(1, new java.sql.Timestamp(now - tacacsRetention.toMillis()));
                while (ps.executeUpdate() > 0) {
                    connection.commit();
                }
            }
            connection.commit();
        }
        if (!sessionsRetention.isZero()) {
            try (PreparedStatement ps = connection.prepareStatement("""
                    DELETE FROM accounting_session WHERE session_key IN (
                        SELECT session_key FROM accounting_session WHERE stopped_at < ? LIMIT 10000)""")) {
                ps.setTimestamp(1, new java.sql.Timestamp(now - sessionsRetention.toMillis()));
                while (ps.executeUpdate() > 0) {
                    connection.commit();
                }
            }
            connection.commit();
        }
    }

    private void dropPartitionsBefore(LocalDate cutoff) throws SQLException {
        List<String> expired = new ArrayList<>();
        try (Statement st = connection.createStatement();
                ResultSet rs = st.executeQuery("""
                        SELECT c.relname FROM pg_inherits i
                        JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent
                        JOIN pg_namespace n ON n.oid = p.relnamespace
                        WHERE p.relname = 'accounting_event' AND n.nspname = current_schema()""")) {
            while (rs.next()) {
                String name = rs.getString(1);
                if (name.matches("accounting_event_\\d{8}")
                        && LocalDate.parse(name.substring(name.length() - 8), PARTITION)
                                .isBefore(cutoff)) {
                    expired.add(name);
                }
            }
        }
        connection.commit();
        connection.setAutoCommit(true); // DETACH … CONCURRENTLY cannot run inside a transaction block
        try (Statement st = connection.createStatement()) {
            for (String name : expired) {
                st.execute("ALTER TABLE accounting_event DETACH PARTITION " + name + " CONCURRENTLY");
                st.execute("DROP TABLE " + name);
                partitions.remove(LocalDate.parse(name.substring(name.length() - 8), PARTITION));
            }
        } finally {
            connection.setAutoCommit(false);
        }
    }

    // ---- COPY text format ----------------------------------------------------------------------

    /** The events as COPY rows for {@code staging_event}, in its column order. */
    CopyText eventText(List<ExportEvent> rows) {
        CopyText t = text.reset();
        for (ExportEvent e : rows) {
            byte[] raw = e.rawAttributes();
            Attributes.Fields c = attributes.fields(raw);
            t.day(e.commitTime());
            t.uuid(e.eventId());
            t.number(e.logPosition());
            t.timestampMillis(e.commitTime());
            t.timestampSeconds(e.eventTimestamp());
            t.number(e.nasId());
            t.number(e.serverId());
            t.uuid(e.sessionKey());
            t.text(e.acctSessionId());
            t.number(e.statusType());
            t.number(e.outcome().ordinal() + 1); // 1 applied, 2 stale, 3 merged
            t.number(e.sessionTime());
            t.number(e.inputOctets());
            t.number(e.outputOctets());
            text(t, raw, c, Attributes.Fields.USER_NAME);
            t.ipv4(c.framedIp());
            t.ipv4(c.nasIp());
            text(t, raw, c, Attributes.Fields.CALLING_STATION_ID);
            terminateCause(t, c);
            t.raw("0");
            t.number(Attributes.JSON_FORMAT);
            if (attributeMode.startsWith("json")
                    && attributes.writeJson(e.rawAttributes(), Attributes.COMMON_NAMES, json.reset())) {
                t.utf8Text(json.bytes(), json.length()); // straight from the raw attributes (ADR 0071 X4)
            } else {
                t.text(null);
            }
            t.text(attributeMode.equals("raw") ? "\\x" + HexFormat.of().formatHex(e.rawAttributes()) : null);
            t.text(e.nasDevice());
            text(t, raw, c, Attributes.Fields.MULTI_SESSION_ID);
            t.text(e.virtualServer()); // V6, ADR 0074
            where(t, raw, c); // V10
            t.endRow();
        }
        return t;
    }

    /** The session snapshots as COPY rows for {@code staging_session}, in its column order. */
    CopyText sessionText(List<SessionSnapshot> sessions) {
        CopyText t = text.reset();
        for (SessionSnapshot s : sessions) {
            byte[] raw = s.rawAttributes();
            Attributes.Fields c = attributes.fields(raw);
            t.uuid(s.sessionKey());
            t.number(s.nasId());
            t.text(s.acctSessionId());
            text(t, raw, c, Attributes.Fields.USER_NAME);
            text(t, raw, c, Attributes.Fields.CALLING_STATION_ID);
            t.ipv4(c.framedIp());
            t.ipv4(c.nasIp());
            t.raw(s.state() == SessionSnapshot.State.ACTIVE ? "1" : "2");
            t.number(s.closeCause().ordinal());
            terminateCause(t, c);
            t.number(s.statusType());
            t.number(s.sessionTime());
            t.number(s.inputOctets());
            t.number(s.outputOctets());
            t.timestampMillis(s.startedAt());
            t.timestampMillis(s.lastReceivedAt());
            t.timestampMillis(s.stoppedAt());
            t.raw("0");
            t.number(s.projectionVersion());
            t.text(s.nasDevice());
            text(t, raw, c, Attributes.Fields.MULTI_SESSION_ID);
            t.text(s.virtualServer()); // V6, ADR 0074: null when this change does not know it
            where(t, raw, c); // V10: null when this change does not carry them
            t.endRow();
        }
        return t;
    }

    /**
     * Where the device connected (schema version 10): Called-Station-Id, NAS-Port-Id, NAS-Port-Type and the IPv6
     * prefixes, in the columns' order.
     */
    private static void where(CopyText t, byte[] raw, Attributes.Fields c) {
        text(t, raw, c, Attributes.Fields.CALLED_STATION_ID);
        text(t, raw, c, Attributes.Fields.NAS_PORT_ID);
        if (c.nasPortType() < 0) {
            t.number((Long) null);
        } else {
            t.number(c.nasPortType());
        }
        t.ipv6Prefix(
                raw, c.offset(Attributes.Fields.FRAMED_IPV6_PREFIX), c.length(Attributes.Fields.FRAMED_IPV6_PREFIX));
        t.ipv6Prefix(
                raw,
                c.offset(Attributes.Fields.DELEGATED_IPV6_PREFIX),
                c.length(Attributes.Fields.DELEGATED_IPV6_PREFIX));
    }

    /** A common text attribute straight from the raw bytes (the {@code Fields} view is valid for this row only). */
    private static void text(CopyText t, byte[] raw, Attributes.Fields fields, int text) {
        t.utf8(raw, fields.offset(text), fields.length(text));
    }

    private static void terminateCause(CopyText t, Attributes.Fields fields) {
        if (fields.hasTerminateCause()) {
            t.number(fields.terminateCause());
        } else {
            t.number((Long) null);
        }
    }

    private static LocalDate day(long epochMillis) {
        return Instant.ofEpochMilli(epochMillis).atZone(ZoneOffset.UTC).toLocalDate();
    }

    @Override
    public void close() {
        if (connection != null) {
            try {
                connection.close();
            } catch (SQLException ignored) {
                // already broken
            }
            connection = null;
        }
    }

    private static final String INSERT_TACACS = """
            INSERT INTO tacacs_accounting (event_id, log_position, committed_at, device_id, server_id, record, flags,
                user_name, port, remote_address, privilege_level, authen_method, authen_type, authen_service, task_id,
                service, cmd, arguments, virtual_server)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT (event_id) DO NOTHING""";

    private static final String INSERT_EVENTS = "INSERT INTO accounting_event SELECT * FROM staging_event "
            + "ON CONFLICT (commit_day, event_id) DO NOTHING";

    private static final String UPSERT_SESSIONS = """
            INSERT INTO accounting_session SELECT * FROM staging_session
            ON CONFLICT (session_key) DO UPDATE SET
                acct_session_id = COALESCE(EXCLUDED.acct_session_id, accounting_session.acct_session_id),
                user_name = COALESCE(EXCLUDED.user_name, accounting_session.user_name),
                calling_station_id = COALESCE(EXCLUDED.calling_station_id, accounting_session.calling_station_id),
                framed_ip = COALESCE(EXCLUDED.framed_ip, accounting_session.framed_ip),
                nas_ip = COALESCE(EXCLUDED.nas_ip, accounting_session.nas_ip),
                state = EXCLUDED.state,
                close_cause = EXCLUDED.close_cause,
                terminate_cause = COALESCE(EXCLUDED.terminate_cause, accounting_session.terminate_cause),
                status_type = EXCLUDED.status_type,
                session_seconds = COALESCE(EXCLUDED.session_seconds, accounting_session.session_seconds),
                input_octets = EXCLUDED.input_octets,
                output_octets = EXCLUDED.output_octets,
                started_at = COALESCE(EXCLUDED.started_at, accounting_session.started_at),
                last_received_at = EXCLUDED.last_received_at,
                stopped_at = EXCLUDED.stopped_at,
                quality_flags = EXCLUDED.quality_flags,
                projection_version = EXCLUDED.projection_version,
                nas_device = COALESCE(EXCLUDED.nas_device, accounting_session.nas_device),
                acct_multi_session_id = COALESCE(EXCLUDED.acct_multi_session_id, accounting_session.acct_multi_session_id),
                virtual_server = COALESCE(EXCLUDED.virtual_server, accounting_session.virtual_server),
                called_station_id = COALESCE(EXCLUDED.called_station_id, accounting_session.called_station_id),
                nas_port_id = COALESCE(EXCLUDED.nas_port_id, accounting_session.nas_port_id),
                nas_port_type = COALESCE(EXCLUDED.nas_port_type, accounting_session.nas_port_type),
                framed_ipv6_prefix = COALESCE(EXCLUDED.framed_ipv6_prefix, accounting_session.framed_ipv6_prefix),
                delegated_ipv6_prefix = COALESCE(EXCLUDED.delegated_ipv6_prefix, accounting_session.delegated_ipv6_prefix)
            WHERE accounting_session.projection_version < EXCLUDED.projection_version""";

    /** FreeRADIUS {@code radacct} column names over {@code accounting_session} (read-only). */
    private static final String RADACCT_VIEW = """
            CREATE OR REPLACE VIEW radacct AS SELECT
                session_key::text AS acctuniqueid,
                acct_session_id AS acctsessionid,
                user_name AS username,
                nas_ip AS nasipaddress,
                started_at AS acctstarttime,
                last_received_at AS acctupdatetime,
                stopped_at AS acctstoptime,
                session_seconds AS acctsessiontime,
                input_octets AS acctinputoctets,
                output_octets AS acctoutputoctets,
                calling_station_id AS callingstationid,
                framed_ip AS framedipaddress,
                CASE close_cause WHEN 2 THEN 'NAS-Reboot' WHEN 3 THEN 'Session-Timeout'
                    ELSE terminate_cause::text END AS acctterminatecause,
                nas_device AS nasidentifier,
                called_station_id AS calledstationid,
                nas_port_id AS nasportid
            FROM accounting_session""";
}

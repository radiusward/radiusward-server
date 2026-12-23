/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.postgres;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.export.AccountingSink;
import io.radiusward.export.AccountingSinkContract;
import io.radiusward.export.Attributes;
import io.radiusward.export.Batch;
import io.radiusward.export.ExportEvent;
import io.radiusward.export.FencedException;
import io.radiusward.export.SessionSnapshot;
import io.radiusward.export.SinkContext;
import io.radiusward.radius.dictionary.DictionaryLoader;
import io.radiusward.testing.Postgres;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * Against a real PostgreSQL 17 (Testcontainers). Skipped without Docker, unless
 * {@code -Dradiusward.require.docker=true} (CI), where a missing Docker fails the build.
 */
class PostgresSinkTest extends AccountingSinkContract {

    private static final Attributes ATTRIBUTES = new Attributes(DictionaryLoader.loadBundled());
    private static final AtomicInteger SCHEMAS = new AtomicInteger();
    private static Postgres postgres;

    private String schema;

    @BeforeAll
    static void startPostgres() {
        postgres = Postgres.start();
    }

    @AfterAll
    static void stopPostgres() {
        if (postgres != null) {
            postgres.close();
        }
    }

    @BeforeEach
    void freshSchema() throws SQLException {
        schema = "t" + SCHEMAS.incrementAndGet();
        try (Connection c = connect(null);
                Statement st = c.createStatement()) {
            st.execute("CREATE SCHEMA " + schema);
        }
    }

    private Connection connect(String inSchema) throws SQLException {
        String url = postgres.url() + (inSchema == null ? "" : "&currentSchema=" + inSchema);
        return DriverManager.getConnection(url.replaceFirst("\\?&", "?"), postgres.user(), postgres.password());
    }

    private String url() {
        String url = postgres.url();
        return url + (url.contains("?") ? "&" : "?") + "currentSchema=" + schema;
    }

    @Override
    protected AccountingSink openSink() throws Exception {
        return open(Map.of());
    }

    private PostgresSink open(Map<String, String> extra) throws Exception {
        Map<String, String> settings = new HashMap<>(Map.of(
                "url", url(), "user", postgres.user(), "password", postgres.password(), "mode", "sessions+events"));
        settings.putAll(extra);
        PostgresSink sink = new PostgresSink();
        sink.open(new SinkContext("pg", 0, settings, ATTRIBUTES));
        return sink;
    }

    private static final byte[] ALICE = {1, 7, 'a', 'l', 'i', 'c', 'e', 8, 6, 100, 64, 0, 10};
    private static final UUID SESSION = new UUID(1, 1);
    /** Recent enough for the default 90-day event retention. */
    private static final long T = System.currentTimeMillis();

    private static ExportEvent event(long n, long position, long commitTime) {
        return new ExportEvent(
                new UUID(9, n),
                position,
                commitTime,
                7,
                1,
                SESSION,
                "s1",
                3,
                ExportEvent.EventOutcome.APPLIED,
                n * 60,
                null,
                n * 10,
                n * 20,
                ALICE);
    }

    private static SessionSnapshot session(
            long version, long seconds, SessionSnapshot.State state, byte[] raw, String id) {
        return new SessionSnapshot(
                SESSION,
                version,
                7,
                id,
                state,
                state == SessionSnapshot.State.STOPPED
                        ? SessionSnapshot.CloseCause.STOP
                        : SessionSnapshot.CloseCause.NONE,
                3,
                seconds,
                seconds * 10,
                seconds * 20,
                T + version,
                version == 100 ? T : null,
                state == SessionSnapshot.State.STOPPED ? T + version : null,
                raw);
    }

    private static Batch batch(
            long epoch, long from, long to, List<ExportEvent> events, List<SessionSnapshot> sessions) {
        return new Batch("pg", epoch, from, to, 0, events, sessions);
    }

    private long count(String sql) throws SQLException {
        try (Connection c = connect(schema);
                Statement st = c.createStatement();
                ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getLong(1);
        }
    }

    private String value(String sql) throws SQLException {
        try (Connection c = connect(schema);
                Statement st = c.createStatement();
                ResultSet rs = st.executeQuery(sql)) {
            return rs.next() ? rs.getString(1) : null;
        }
    }

    @Test
    void sameBatchTwiceChangesNothing() throws Exception {
        try (PostgresSink sink = open(Map.of())) {
            assertThat(sink.storedPosition()).isEqualTo(-1);
            Batch b = batch(
                    1,
                    0,
                    200,
                    List.of(event(1, 100, T), event(2, 200, (T + 60_000))),
                    List.of(session(200, 120, SessionSnapshot.State.ACTIVE, ALICE, "s1")));
            sink.write(b);
            sink.write(b);
            assertThat(sink.storedPosition()).isEqualTo(200);
        }
        assertThat(count("SELECT count(*) FROM accounting_event")).isEqualTo(2);
        assertThat(count("SELECT count(*) FROM accounting_session")).isEqualTo(1);
        assertThat(value("SELECT user_name || ' ' || framed_ip FROM accounting_session"))
                .isEqualTo("alice 100.64.0.10/32");
        assertThat(value("SELECT attributes::text FROM accounting_event LIMIT 1"))
                .isNull(); // only typed attributes
    }

    private static io.radiusward.export.TacacsRecord tacacs(long key, long position, long committed, String... args) {
        return new io.radiusward.export.TacacsRecord(
                new java.util.UUID(0x7ac, key),
                position,
                committed,
                1001,
                1,
                io.radiusward.export.TacacsRecord.STOP,
                "alice",
                "vty0",
                "192.0.2.9",
                15,
                6,
                1,
                1,
                List.of(args));
    }

    /** TACACS+ accounting records (ADR 0070): inserted if absent by their record key, in every storage mode. */
    @Test
    void tacacsRecordsAreKeptOnceInEveryMode() throws Exception {
        io.radiusward.export.TacacsRecord show =
                tacacs(1, 100, T, "task_id=7", "service=shell", "cmd=show version <cr>", "timezone*UTC");
        try (PostgresSink sink = open(Map.of("mode", "sessions"))) {
            Batch b = new Batch("pg", 1, 0, 100, T, List.of(), List.of(), List.of(show));
            sink.write(b);
            sink.write(b);
            Batch resent = new Batch(
                    "pg", 1, 100, 300, T, List.of(), List.of(), List.of(tacacs(1, 250, T + 60_000, "task_id=7")));
            sink.write(resent); // the same record committed again later, past the cluster's window
        }
        assertThat(count("SELECT count(*) FROM tacacs_accounting")).isEqualTo(1);
        assertThat(value("SELECT record || ' ' || user_name || ' ' || task_id || ' ' || service || ' ' || cmd"
                        + " FROM tacacs_accounting"))
                .isEqualTo("stop alice 7 shell show version <cr>");
        assertThat(value("SELECT array_to_string(arguments, '|') FROM tacacs_accounting"))
                .isEqualTo("task_id=7|service=shell|cmd=show version <cr>|timezone*UTC");
        assertThat(value("SELECT log_position || ' ' || device_id || ' ' || privilege_level FROM tacacs_accounting"))
                .as("the first one kept")
                .isEqualTo("100 1001 15");
        assertThat(value("SELECT virtual_server FROM tacacs_accounting"))
                .as("a record from before virtual servers named theirs")
                .isEqualTo("default");
    }

    /** ADR 0074: the virtual server whose listener the device reached, kept with its record. */
    @Test
    void aTacacsRecordKeepsItsVirtualServer() throws Exception {
        io.radiusward.export.TacacsRecord r = tacacs(9, 100, T, "task_id=9");
        io.radiusward.export.TacacsRecord harbour = new io.radiusward.export.TacacsRecord(
                r.eventId(),
                r.logPosition(),
                r.commitTime(),
                r.deviceId(),
                r.serverId(),
                r.flags(),
                r.user(),
                r.port(),
                r.remoteAddress(),
                r.privilegeLevel(),
                r.authenMethod(),
                r.authenType(),
                r.authenService(),
                r.arguments(),
                "harbour");
        try (PostgresSink sink = open(Map.of("mode", "sessions"))) {
            sink.write(new Batch("pg", 1, 0, 100, T, List.of(), List.of(), List.of(harbour)));
        }
        assertThat(value("SELECT virtual_server FROM tacacs_accounting")).isEqualTo("harbour");
    }

    @Test
    void aTacacsRecordTheDatabaseRefusesGoesToQuarantine() throws Exception {
        try (PostgresSink sink = open(Map.of())) {
            sink.write(new Batch(
                    "pg",
                    1,
                    0,
                    100,
                    T,
                    List.of(),
                    List.of(),
                    List.of(tacacs(2, 50, T, "task_id=8"), tacacs(3, 90, T, "cmd=bad\u0000byte"))));
            assertThat(sink.storedPosition()).isEqualTo(100);
        }
        assertThat(count("SELECT count(*) FROM tacacs_accounting"))
                .as("the good one")
                .isEqualTo(1);
        assertThat(value("SELECT payload FROM quarantine")).isEqualTo("tacacs " + new java.util.UUID(0x7ac, 3));
    }

    @Test
    void expiredTacacsRecordsAreRemoved() throws Exception {
        long old = System.currentTimeMillis() - java.time.Duration.ofDays(120).toMillis();
        try (PostgresSink sink = open(Map.of())) {
            sink.write(new Batch(
                    "pg",
                    1,
                    0,
                    100,
                    old,
                    List.of(),
                    List.of(),
                    List.of(tacacs(4, 50, old, "task_id=1"), tacacs(5, 90, System.currentTimeMillis(), "task_id=2"))));
        }
        try (PostgresSink again = open(Map.of())) { // housekeeping runs after the first write of a session
            again.write(new Batch("pg", 1, 100, 200, T, List.of(), List.of()));
        }
        assertThat(value("SELECT string_agg(task_id, ',') FROM tacacs_accounting"))
                .as("90 days by default")
                .isEqualTo("2");
    }

    @Test
    void sessionsOnlyMoveForwardAndClosuresKeepWhatTheyDoNotKnow() throws Exception {
        try (PostgresSink sink = open(Map.of())) {
            sink.write(
                    batch(1, 0, 100, List.of(), List.of(session(100, 0, SessionSnapshot.State.ACTIVE, ALICE, "s1"))));
            sink.write(batch(
                    1, 100, 300, List.of(), List.of(session(300, 180, SessionSnapshot.State.ACTIVE, ALICE, "s1"))));
            sink.write(batch(
                    1, 300, 400, List.of(), List.of(session(200, 60, SessionSnapshot.State.ACTIVE, ALICE, "s1"))));
            assertThat(count("SELECT session_seconds FROM accounting_session"))
                    .as("older version ignored")
                    .isEqualTo(180);
            // a closure (NAS restart) has no session id or attributes
            sink.write(batch(
                    1,
                    400,
                    500,
                    List.of(),
                    List.of(new SessionSnapshot(
                            SESSION,
                            500,
                            7,
                            null,
                            SessionSnapshot.State.STOPPED,
                            SessionSnapshot.CloseCause.NAS_RESTART,
                            3,
                            180L,
                            1800,
                            3600,
                            (T + 900_000),
                            null,
                            (T + 900_000),
                            null))));
        }
        assertThat(value("SELECT acct_session_id || ' ' || user_name || ' ' || state || ' ' || close_cause "
                        + "|| ' ' || (started_at IS NOT NULL) FROM accounting_session"))
                .isEqualTo("s1 alice 2 2 true");
    }

    @Test
    void lateStartReplacesTheDerivedStartTimeAndKeepsTheCounters() throws Exception {
        long derived = T - 300_000;
        long real = T - 302_000;
        try (PostgresSink sink = open(Map.of())) {
            // interim without a Start: the exporter derives the start from the event time and the session time
            sink.write(batch(1, 0, 100, List.of(event(5, 100, T)), List.of(started(100, 300, 3, derived))));
            assertThat(value("SELECT (extract(epoch FROM started_at) * 1000)::bigint FROM accounting_session"))
                    .isEqualTo(Long.toString(derived));
            // the late Start: merged, same counters, its own Event-Timestamp as the start
            ExportEvent start = new ExportEvent(
                    new UUID(9, 99),
                    200,
                    T + 5_000,
                    7,
                    1,
                    SESSION,
                    "s1",
                    1,
                    ExportEvent.EventOutcome.MERGED,
                    null,
                    real / 1000,
                    0,
                    0,
                    ALICE);
            sink.write(batch(1, 100, 200, List.of(start), List.of(started(200, 300, 3, real))));
            // a later interim knows no start time: the stored one stays
            sink.write(batch(1, 200, 300, List.of(), List.of(started(300, 600, 3, null))));
        }
        assertThat(value("SELECT (extract(epoch FROM started_at) * 1000)::bigint || ' ' || session_seconds || ' '"
                        + " || input_octets || ' ' || status_type FROM accounting_session"))
                .isEqualTo(real + " 600 6000 3");
        assertThat(value("SELECT outcome FROM accounting_event WHERE status_type = 1"))
                .as("1 applied, 2 stale, 3 merged")
                .isEqualTo("3");
    }

    private static SessionSnapshot started(long version, long seconds, int statusType, Long startedAt) {
        return new SessionSnapshot(
                SESSION,
                version,
                7,
                "s1",
                SessionSnapshot.State.ACTIVE,
                SessionSnapshot.CloseCause.NONE,
                statusType,
                seconds,
                seconds * 10,
                seconds * 20,
                T + version,
                startedAt,
                null,
                ALICE);
    }

    @Test
    void anOlderEpochIsFenced() throws Exception {
        try (PostgresSink newer = open(Map.of());
                PostgresSink older = open(Map.of())) {
            newer.write(batch(5, 0, 100, List.of(event(1, 100, T)), List.of()));
            assertThatThrownBy(() -> older.write(batch(4, 0, 200, List.of(event(2, 200, T)), List.of())))
                    .isInstanceOf(FencedException.class);
            assertThat(newer.storedPosition()).isEqualTo(100);
        }
        assertThat(count("SELECT count(*) FROM accounting_event"))
                .as("fenced batch rolled back")
                .isEqualTo(1);
    }

    @Test
    void aBrokenConnectionLeavesNothingBehind() throws Exception {
        PostgresSink sink = open(Map.of());
        sink.write(batch(1, 0, 100, List.of(event(1, 100, T)), List.of()));
        try (Connection admin = connect(schema);
                Statement st = admin.createStatement()) {
            st.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    + "WHERE application_name = 'radiusward-exporter-pg'");
        }
        assertThatThrownBy(() -> sink.write(batch(1, 100, 200, List.of(event(2, 200, T)), List.of())))
                .isInstanceOf(SQLException.class);
        sink.close();
        try (PostgresSink reopened = open(Map.of())) {
            assertThat(reopened.storedPosition()).isEqualTo(100);
            reopened.write(batch(1, 100, 200, List.of(event(2, 200, T)), List.of()));
        }
        assertThat(count("SELECT count(*) FROM accounting_event")).isEqualTo(2);
    }

    @Test
    void membersStartingTogetherMigrateOnce() throws Exception {
        List<CompletableFuture<PostgresSink>> opening = List.of(0, 1, 2).stream()
                .map(i -> CompletableFuture.supplyAsync(() -> {
                    try {
                        return open(Map.of());
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                }))
                .toList();
        for (CompletableFuture<PostgresSink> f : opening) {
            f.join().close();
        }
        assertThat(count("SELECT count(*) FROM schema_version"))
                .isEqualTo(PostgresSink.migrations().size());
    }

    @Test
    void schemaVersionOneWithDataIsUpgradedForDevicesBehindNat() throws Exception {
        try (Connection c = connect(schema);
                Statement st = c.createStatement()) {
            io.radiusward.export.SqlMigrations.apply(
                    c,
                    PostgresSink.migrations().subList(0, 1),
                    io.radiusward.export.SqlMigrations.Manage.AUTO,
                    "SELECT 1",
                    "SELECT 1");
            // a session written by a version-1 sink
            st.execute("INSERT INTO accounting_session (session_key, nas_id, acct_session_id, state, close_cause,"
                    + " status_type, session_seconds, input_octets, output_octets, last_received_at,"
                    + " projection_version) VALUES ('" + SESSION + "', 7, 's1', 1, 0, 3, 60, 600, 1200, now(), 100)");
        }
        try (PostgresSink sink = open(Map.of("radacct.view", "true"))) {
            assertThat(count("SELECT count(*) FROM schema_version"))
                    .isEqualTo(PostgresSink.migrations().size());
            SessionSnapshot s = session(200, 120, SessionSnapshot.State.ACTIVE, ALICE, "s1");
            sink.write(batch(1, 100, 200, List.of(event(3, 150, T)), List.of(withDevice(s, 999, "ap-17"))));
            // a closure does not know the device: the stored one stays
            sink.write(batch(
                    1,
                    200,
                    300,
                    List.of(),
                    List.of(withDevice(session(300, 180, SessionSnapshot.State.STOPPED, null, null), 0x5eed, null))));
        }
        assertThat(value("SELECT nas_id || ' ' || nas_device || ' ' || session_seconds FROM accounting_session"))
                .as("nas_id stays the entry the session was first written with")
                .isEqualTo("7 ap-17 180");
        assertThat(value("SELECT nasidentifier FROM radacct")).isEqualTo("ap-17");
        assertThat(count("SELECT count(*) FROM accounting_event WHERE nas_device IS NULL"))
                .isEqualTo(1);
        assertThat(count("SELECT count(*) FROM accounting_event WHERE server_id IS NOT NULL"))
                .as("version 4 renamed gateway_id")
                .isEqualTo(1);
    }

    @Test
    void roamingSessionsAreLinkedByAcctMultiSessionId() throws Exception {
        // a client roams from AP 1 to AP 2: two sessions (one per AP), one Acct-Multi-Session-Id
        byte[] ap1 = {1, 7, 'a', 'l', 'i', 'c', 'e', 50, 9, 'm', 's', '-', '7', 'f', '3', 'a'};
        try (PostgresSink sink = open(Map.of())) {
            SessionSnapshot first = session(100, 600, SessionSnapshot.State.STOPPED, ap1, "ap1-s");
            SessionSnapshot second = new SessionSnapshot(
                    new UUID(2, 2),
                    200,
                    7,
                    "ap2-s",
                    SessionSnapshot.State.ACTIVE,
                    SessionSnapshot.CloseCause.NONE,
                    3,
                    60L,
                    600,
                    1200,
                    T + 200,
                    T,
                    null,
                    ap1);
            sink.write(batch(1, 0, 200, List.of(event(1, 100, T)), List.of(first, second)));
            // a closure carries no attributes: the stored id stays
            sink.write(batch(
                    1,
                    200,
                    300,
                    List.of(),
                    List.of(withDevice(session(300, 900, SessionSnapshot.State.STOPPED, null, null), 7, null))));
        }
        assertThat(count("SELECT count(*) FROM accounting_session WHERE acct_multi_session_id = 'ms-7f3a'"))
                .isEqualTo(2);
        assertThat(value("SELECT indexdef FROM pg_indexes WHERE indexname = 'accounting_session_multi'"))
                .contains("acct_multi_session_id");
    }

    @Test
    void whereTheDeviceConnectedIsKeptOnTheSessionAndTheRadacctView() throws Exception {
        java.io.ByteArrayOutputStream a = new java.io.ByteArrayOutputStream();
        a.writeBytes(new byte[] {1, 7, 'c', 'a', 'r', 'o', 'l'});
        byte[] called = "A4-83-E7-00-11-22:staff".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        a.write(30); // Called-Station-Id
        a.write(called.length + 2);
        a.writeBytes(called);
        a.writeBytes(new byte[] {87, 7, 'w', 'l', 'a', 'n', '1'}); // NAS-Port-Id
        a.writeBytes(new byte[] {61, 6, 0, 0, 0, 19}); // NAS-Port-Type Wireless-802.11
        a.writeBytes(new byte[] {123, 11, 0, 56, 0x20, 0x01, 0x0d, (byte) 0xb8, 0x00, 0x0a, 0x0b}); // Delegated /56
        a.writeBytes(new byte[] {97, 12, 0, 64, 0x20, 0x01, 0x0d, (byte) 0xb8, 0, 1, 0, 2}); // Framed /64
        byte[] raw = a.toByteArray();
        try (PostgresSink sink = open(Map.of("radacct.view", "true"))) {
            sink.write(
                    batch(1, 0, 100, List.of(), List.of(session(100, 600, SessionSnapshot.State.ACTIVE, raw, "s-9"))));
            // a closure carries no attributes: what the session's events said stays
            sink.write(batch(
                    1,
                    100,
                    200,
                    List.of(),
                    List.of(withDevice(session(200, 900, SessionSnapshot.State.STOPPED, null, null), 7, null))));
        }
        assertThat(value("SELECT called_station_id || ' ' || nas_port_id || ' ' || nas_port_type || ' '"
                        + " || host(framed_ipv6_prefix) || '/' || masklen(framed_ipv6_prefix) || ' '"
                        + " || delegated_ipv6_prefix::text FROM accounting_session"))
                .isEqualTo("A4-83-E7-00-11-22:staff wlan1 19 2001:db8:1:2::/64 2001:db8:a:b00::/56");
        assertThat(count("SELECT count(*) FROM accounting_session WHERE delegated_ipv6_prefix <<= '2001:db8::/32'"))
                .as("searchable as addresses")
                .isEqualTo(1);
        assertThat(value("SELECT calledstationid || ' ' || nasportid FROM radacct"))
                .isEqualTo("A4-83-E7-00-11-22:staff wlan1");
        assertThat(
                        count(
                                "SELECT count(*) FROM accounting_session WHERE stopped_at IS NULL AND substring(called_station_id"
                                        + " from '^(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12}):(.+)$') = 'staff'"))
                .as("the SSID as readers take it")
                .isZero(); // closed by then
        assertThat(value("SELECT string_agg(indexname, ',' ORDER BY indexname) FROM pg_indexes WHERE schemaname ="
                        + " current_schema() AND indexname LIKE 'accounting_session_online%'"))
                .isEqualTo(
                        "accounting_session_online,accounting_session_online_ssid,accounting_session_online_started");
    }

    /** Schema version 11: the indexes readers of a large history use, and the queries that reach them. */
    @Test
    void readersOfALargeHistoryHaveTheirIndexes() throws Exception {
        try (PostgresSink sink = open(Map.of("mode", "sessions+events"))) {
            sink.write(
                    batch(1, 0, 100, List.of(), List.of(session(100, 600, SessionSnapshot.State.ACTIVE, null, "s-1"))));
        }
        assertThat(value("SELECT string_agg(indexname, ',' ORDER BY indexname) FROM pg_indexes WHERE schemaname ="
                        + " current_schema() AND indexname IN ('accounting_event_position', 'accounting_session_stopped',"
                        + " 'accounting_session_started', 'accounting_session_mac')"))
                .isEqualTo("accounting_event_position,accounting_session_mac,accounting_session_started,"
                        + "accounting_session_stopped");
        try (Connection c = connect(schema);
                Statement st = c.createStatement()) {
            st.execute("SET enable_seqscan = off"); // a few rows: show that the index can serve the query
            assertThat(plan(
                            st,
                            "SELECT session_key FROM accounting_session WHERE stopped_at >= now() - interval '1 day'"
                                    + " ORDER BY stopped_at DESC, session_key LIMIT 100"))
                    .contains("accounting_session_stopped");
            assertThat(plan(
                            st,
                            "SELECT session_key FROM accounting_session WHERE lower(regexp_replace(calling_station_id,"
                                    + " '[^0-9A-Fa-f]', '', 'g')) = '8463b0e4b2ba'"))
                    .contains("accounting_session_mac");
            assertThat(plan(
                            st,
                            "SELECT count(*) FROM accounting_session WHERE started_at >= now() - interval '30 days'"))
                    .contains("accounting_session_started");
            assertThat(plan(st, "SELECT log_position FROM accounting_event ORDER BY log_position DESC LIMIT 50"))
                    .as("each day partition's copy of the index, read backwards and merged: no sort")
                    .contains("Index Only Scan Backward using accounting_event_")
                    .contains("_log_position_idx")
                    .doesNotContain("Sort  (");
        }
    }

    /** Schema version 12: each user's use per month, kept equal to their sessions as the sink writes them. */
    @Test
    void theUsePerMonthFollowsTheSessionsAsTheyChange() throws Exception {
        byte[] carol = {1, 7, 'c', 'a', 'r', 'o', 'l'};
        String summary =
                "SELECT sessions || ' ' || seconds || ' ' || input_octets || ' ' || output_octets || ' ' || month"
                        + " FROM accounting_usage_month WHERE user_name = 'carol'";
        String sessions = "SELECT count(*) || ' ' || sum(session_seconds) || ' ' || sum(input_octets) || ' '"
                + " || sum(output_octets) || ' ' || date_trunc('month', min(started_at) AT TIME ZONE 'UTC')::date"
                + " FROM accounting_session WHERE user_name = 'carol'";
        try (PostgresSink sink = open(Map.of("mode", "sessions"))) {
            sink.write(
                    batch(1, 0, 50, List.of(), List.of(session(50, 60, SessionSnapshot.State.ACTIVE, carol, "c-1"))));
            assertThat(value(summary)).as("no start yet: in no month").isNull();
            sink.write(batch(
                    1, 50, 100, List.of(), List.of(session(100, 300, SessionSnapshot.State.ACTIVE, carol, "c-1"))));
            assertThat(value(summary))
                    .as("its Start arrived: counted in its month")
                    .isEqualTo(value(sessions))
                    .startsWith("1 300 3000 6000 ");
            sink.write(batch(
                    1, 100, 200, List.of(), List.of(session(200, 900, SessionSnapshot.State.STOPPED, carol, "c-1"))));
            sink.write(batch(
                    1, 200, 210, List.of(), List.of(session(150, 400, SessionSnapshot.State.ACTIVE, carol, "c-1"))));
            assertThat(value(summary))
                    .as("stopped: its last values; an older change, not applied, changes nothing")
                    .isEqualTo(value(sessions))
                    .startsWith("1 900 9000 18000 ");
        }
        assertThat(count("SELECT count(*) FROM accounting_usage_month")).isEqualTo(1);
        try (Connection c = connect(schema);
                Statement st = c.createStatement()) {
            st.execute("DELETE FROM accounting_session WHERE user_name = 'carol'");
        }
        assertThat(value(summary))
                .as("the purge of kept sessions leaves the use of their month")
                .startsWith("1 900 9000 18000 ");
    }

    private static String plan(Statement st, String query) throws Exception {
        StringBuilder out = new StringBuilder();
        try (ResultSet r = st.executeQuery("EXPLAIN " + query)) {
            while (r.next()) {
                out.append(r.getString(1)).append('\n');
            }
        }
        return out.toString();
    }

    private static SessionSnapshot withDevice(SessionSnapshot s, int nasId, String device) {
        return new SessionSnapshot(
                s.sessionKey(),
                s.projectionVersion(),
                nasId,
                s.acctSessionId(),
                s.state(),
                s.closeCause(),
                s.statusType(),
                s.sessionTime(),
                s.inputOctets(),
                s.outputOctets(),
                s.lastReceivedAt(),
                s.startedAt(),
                s.stoppedAt(),
                s.rawAttributes(),
                device);
    }

    /** A copy of {@code s} on virtual server {@code virtualServer} ({@code null}: this change does not know it). */
    private static SessionSnapshot onVirtualServer(SessionSnapshot s, String virtualServer) {
        return new SessionSnapshot(
                s.sessionKey(),
                s.projectionVersion(),
                s.nasId(),
                s.acctSessionId(),
                s.state(),
                s.closeCause(),
                s.statusType(),
                s.sessionTime(),
                s.inputOctets(),
                s.outputOctets(),
                s.lastReceivedAt(),
                s.startedAt(),
                s.stoppedAt(),
                s.rawAttributes(),
                s.nasDevice(),
                virtualServer);
    }

    /** ADR 0074, V4b: a schema from before virtual servers gains the columns, its rows default's. */
    @Test
    void schemaVersionFiveIsUpgradedForVirtualServers() throws Exception {
        try (Connection c = connect(schema);
                Statement st = c.createStatement()) {
            io.radiusward.export.SqlMigrations.apply(
                    c,
                    PostgresSink.migrations().subList(0, 5),
                    io.radiusward.export.SqlMigrations.Manage.AUTO,
                    "SELECT 1",
                    "SELECT 1");
            st.execute("INSERT INTO accounting_session (session_key, nas_id, acct_session_id, state, close_cause,"
                    + " status_type, session_seconds, input_octets, output_octets, last_received_at,"
                    + " projection_version) VALUES ('" + new UUID(5, 5) + "', 7, 'old', 1, 0, 3, 60, 600, 1200, now(),"
                    + " 100)");
        }
        try (PostgresSink sink = open(Map.of())) {
            ExportEvent e = event(3, 150, T);
            ExportEvent onHarbour = new ExportEvent(
                    e.eventId(),
                    e.logPosition(),
                    e.commitTime(),
                    e.nasId(),
                    e.serverId(),
                    e.sessionKey(),
                    e.acctSessionId(),
                    e.statusType(),
                    e.outcome(),
                    e.sessionTime(),
                    e.eventTimestamp(),
                    e.inputOctets(),
                    e.outputOctets(),
                    e.rawAttributes(),
                    null,
                    "harbour");
            SessionSnapshot s = session(200, 120, SessionSnapshot.State.ACTIVE, ALICE, "s1");
            sink.write(batch(1, 100, 200, List.of(onHarbour), List.of(onVirtualServer(s, "harbour"))));
            // a closure without an event of its own does not know it: the stored one stays
            sink.write(batch(
                    1, 200, 300, List.of(), List.of(session(300, 180, SessionSnapshot.State.STOPPED, null, null))));
        }
        assertThat(value("SELECT virtual_server FROM accounting_session WHERE acct_session_id = 'old'"))
                .as("a row from before virtual servers")
                .isEqualTo("default");
        assertThat(value("SELECT virtual_server || ' ' || session_seconds FROM accounting_session"
                        + " WHERE session_key = '" + SESSION + "'"))
                .isEqualTo("harbour 180");
        assertThat(value("SELECT virtual_server FROM accounting_event")).isEqualTo("harbour");
    }

    @Test
    void validateAndNoneNeverRunDdl() throws Exception {
        assertThatThrownBy(() -> open(Map.of("schema.manage", "validate")))
                .hasMessageContaining("schema_version is missing");
        assertThat(count("SELECT count(*) FROM information_schema.tables WHERE table_schema = '" + schema + "'"))
                .isZero();
        open(Map.of()).close(); // auto
        try (Connection c = connect(schema);
                Statement st = c.createStatement()) {
            st.execute("UPDATE schema_version SET checksum = 'changed'");
        }
        assertThatThrownBy(() -> open(Map.of("schema.manage", "validate"))).hasMessageContaining("was changed");
        open(Map.of("schema.manage", "none")).close();
    }

    @Test
    void itsRetentionIsRecordedForReadersOfTheDatabase() throws Exception {
        open(Map.of("events.retention", "30d", "sessions.retention", "400d")).close();
        try (Connection c = connect(schema);
                Statement st = c.createStatement();
                ResultSet rs =
                        st.executeQuery("SELECT sink, mode, events_retention_seconds, sessions_retention_seconds,"
                                + " tacacs_retention_seconds FROM sink_settings")) {
            assertThat(rs.next()).isTrue();
            assertThat(rs.getString(1)).isEqualTo("pg");
            assertThat(rs.getString(2)).isEqualTo("sessions+events");
            assertThat(rs.getLong(3)).isEqualTo(30L * 86_400);
            assertThat(rs.getLong(4)).isEqualTo(400L * 86_400);
            assertThat(rs.getLong(5)).as("the default: 90 days").isEqualTo(90L * 86_400);
            assertThat(rs.next()).as("one row per sink").isFalse();
        }
        open(Map.of("mode", "sessions", "tacacs.retention", "0")).close();
        assertThat(count("SELECT count(*) FROM sink_settings WHERE mode = 'sessions' AND sessions_retention_seconds = 0"
                        + " AND tacacs_retention_seconds = 0"))
                .as("opened again with other settings: they replace the row; 0 keeps for good")
                .isEqualTo(1);
        try (Connection c = connect(schema);
                Statement st = c.createStatement()) {
            st.execute("DROP TABLE sink_settings");
        }
        open(Map.of("schema.manage", "none")).close(); // a schema it does not manage, without the table: still opens
    }

    @Test
    void expiredEventPartitionsAreDropped() throws Exception {
        long old = T - 100L * 86_400_000L;
        try (PostgresSink sink = open(Map.of("events.retention", "90d"))) {
            sink.write(batch(1, 0, 100, List.of(event(1, 100, old)), List.of()));
        }
        try (PostgresSink sink = open(Map.of("events.retention", "90d"))) {
            sink.write(batch(1, 100, 200, List.of(event(2, 200, System.currentTimeMillis())), List.of()));
        }
        assertThat(count("SELECT count(*) FROM accounting_event"))
                .as("the 100-day-old event is gone")
                .isEqualTo(1);
        assertThat(count("SELECT count(*) FROM pg_tables WHERE schemaname = '" + schema
                        + "' AND tablename LIKE 'accounting_event_%'"))
                .as("today and two days ahead")
                .isEqualTo(3);
    }

    @Test
    void rowsWithDataErrorsGoToQuarantine() throws Exception {
        // a source event time PostgreSQL cannot store (year ~31 million) is a data error for that row only
        ExportEvent broken = new ExportEvent(
                new UUID(9, 99),
                300,
                T,
                7,
                1,
                SESSION,
                "s1",
                3,
                ExportEvent.EventOutcome.APPLIED,
                60L,
                1_000_000_000_000_000L,
                1,
                1,
                ALICE);
        try (PostgresSink sink = open(Map.of())) {
            sink.write(batch(1, 0, 300, List.of(event(1, 100, T), broken), List.of()));
            assertThat(sink.storedPosition())
                    .as("the batch still counts as written")
                    .isEqualTo(300);
        }
        assertThat(count("SELECT count(*) FROM accounting_event")).isEqualTo(1);
        assertThat(value("SELECT sink || ' ' || log_position || ' ' || payload FROM quarantine"))
                .isEqualTo("pg 300 event 00000000-0000-0009-0000-000000000063");
    }

    @Test
    void closedSessionsExpireWithSessionsRetention() throws Exception {
        long old = T - 10L * 86_400_000L;
        SessionSnapshot closed = new SessionSnapshot(
                new UUID(5, 5),
                100,
                7,
                "old",
                SessionSnapshot.State.STOPPED,
                SessionSnapshot.CloseCause.STOP,
                2,
                60L,
                1,
                1,
                old,
                old,
                old,
                ALICE);
        try (PostgresSink sink = open(Map.of("sessions.retention", "7d", "mode", "sessions"))) {
            sink.write(batch(
                    1,
                    0,
                    200,
                    List.of(),
                    List.of(closed, session(200, 60, SessionSnapshot.State.ACTIVE, ALICE, "s1"))));
        }
        try (PostgresSink sink = open(Map.of("sessions.retention", "7d", "mode", "sessions"))) {
            sink.write(batch(1, 200, 300, List.of(), List.of())); // housekeeping runs on the first write after open
        }
        assertThat(count("SELECT count(*) FROM accounting_session WHERE acct_session_id = 'old'"))
                .isZero();
        assertThat(count("SELECT count(*) FROM accounting_session WHERE acct_session_id = 's1'"))
                .as("open sessions are kept")
                .isEqualTo(1);
    }

    @Test
    void invalidSettingsAreRejected() {
        assertThatThrownBy(() -> open(Map.of("attributes", "xml"))).hasMessageContaining("expected json, raw or none");
        assertThatThrownBy(() -> open(Map.of("events.retention", "5w")))
                .hasMessageContaining("events.retention: expected a duration");
        assertThatThrownBy(() -> open(Map.of("sessions.retention", "30")))
                .as("a retention needs its unit")
                .hasMessageContaining("sessions.retention: expected a duration with a unit");
    }

    @Test
    void radacctViewForFreeRadiusTools() throws Exception {
        try (PostgresSink sink = open(Map.of("radacct.view", "true"))) {
            sink.write(
                    batch(1, 0, 100, List.of(), List.of(session(100, 0, SessionSnapshot.State.ACTIVE, ALICE, "s1"))));
        }
        assertThat(value("SELECT acctsessionid || ' ' || username || ' ' || (acctstoptime IS NULL) FROM radacct"))
                .isEqualTo("s1 alice true");
    }
}

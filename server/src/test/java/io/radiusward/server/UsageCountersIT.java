/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.common.config.Config;
import io.radiusward.testing.Await;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * The default counter queries (ADR 0049) against PostgreSQL with the sink's {@code accounting_session} columns: time
 * counts only the part of a session after the period began, octets count the sessions seen in the period. Skipped
 * where Docker is missing, a failure where it is required.
 */
@Epic("Authentication")
@Feature("Usage counters")
@Link(
        name = "ADR 0049",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0049-time-and-usage-limits.md")
class UsageCountersIT {

    private PostgreSQLContainer postgres;

    @AfterEach
    void stop() {
        if (postgres != null) {
            postgres.stop();
        }
    }

    @Test
    void defaultQueriesOverTheExportedSessions() throws Exception {
        DockerRequirement.check(
                DockerClientFactory.instance().isDockerAvailable(), Boolean.getBoolean("radiusward.require.docker"));
        postgres = new PostgreSQLContainer("postgres:17-alpine");
        postgres.start();
        Await.database(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
        try (Connection c = DriverManager.getConnection(
                        postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
                Statement s = c.createStatement()) {
            s.execute("CREATE TABLE accounting_session (user_name text, session_seconds bigint,"
                    + " input_octets bigint NOT NULL, output_octets bigint NOT NULL, started_at timestamptz,"
                    + " last_received_at timestamptz NOT NULL, virtual_server text)");
            s.execute("INSERT INTO accounting_session VALUES"
                    // yesterday 23:00 for 2 h: one hour today
                    + " ('alice', 7200, 100, 200, '2027-01-14 23:00:00+00', '2027-01-15 01:00:00+00'),"
                    // today, 30 min
                    + " ('alice', 1800, 1000, 2000, '2027-01-15 05:00:00+00', '2027-01-15 05:30:00+00'),"
                    // last week: nothing today
                    + " ('alice', 600, 5, 5, '2027-01-08 10:00:00+00', '2027-01-08 10:10:00+00'),"
                    // started, no time reported yet
                    + " ('alice', NULL, 0, 0, '2027-01-15 07:59:00+00', '2027-01-15 07:59:00+00'),"
                    + " ('bob', 50, 1, 1, '2027-01-15 06:00:00+00', '2027-01-15 06:01:00+00')");
            // ADR 0074: another virtual server's alice, today and long ago; default's rows above have no column value
            s.execute("INSERT INTO accounting_session VALUES"
                    + " ('alice', 900, 7, 7, '2027-01-15 04:00:00+00', '2027-01-15 04:15:00+00', 'harbour'),"
                    + " ('alice', 60, 1, 1, '2026-12-01 09:00:00+00', '2026-12-01 09:01:00+00', 'harbour'),"
                    + " ('alice', 99, 1, 1, '2027-01-15 03:00:00+00', '2027-01-15 03:01:00+00', 'default')");
        }
        UsageCounters counters = UsageCounters.from(Config.of(Map.of(
                "auth.counters", "daily, data",
                "auth.counter.daily.check", "Max-Daily-Session",
                "auth.counter.data.check", "Max-Monthly-Octets",
                "auth.counter.data.kind", "octets",
                "auth.counter.data.reset", "monthly",
                "auth.counter.sql.url", postgres.getJdbcUrl(),
                "auth.counter.sql.user", postgres.getUsername(),
                "auth.counter.sql.password", postgres.getPassword(),
                "auth.time.zone", "UTC")));
        UsageCounters.Counter daily = counters.counters().get(0);
        UsageCounters.Counter data = counters.counters().get(1);
        Instant today = Instant.parse("2027-01-15T00:00:00Z");
        assertThat(counters.usage(daily, "alice", "default", today)).isEqualTo(3600 + 1800 + 99);
        assertThat(counters.usage(daily, "bob", "default", today)).isEqualTo(50);
        assertThat(counters.usage(daily, "nobody", "default", today)).isZero();
        assertThat(counters.usage(data, "alice", "default", Instant.parse("2027-01-01T00:00:00Z")))
                .isEqualTo(100 + 200 + 1000 + 2000 + 10 + 2);
        assertThat(counters.usage(data, "alice", "default", today)).isEqualTo(100 + 200 + 1000 + 2000 + 2);
        assertThat(counters.firstLogin("alice", "default"))
                .as("Expire-After (ADR 0060)")
                .isEqualTo(Instant.parse("2027-01-08T10:00:00Z"));
        assertThat(counters.firstLogin("nobody", "default")).isNull();
        // ADR 0074: harbour's alice is another person, counted apart
        assertThat(counters.usage(daily, "alice", "harbour", today)).isEqualTo(900);
        assertThat(counters.usage(data, "alice", "harbour", today)).isEqualTo(14);
        assertThat(counters.firstLogin("alice", "harbour")).isEqualTo(Instant.parse("2026-12-01T09:00:00Z"));
        UsageCounters ownQuery = UsageCounters.from(Config.of(Map.of(
                "auth.counters",
                "mine",
                "auth.counter.mine.check",
                "Max-Daily-Session",
                "auth.counter.mine.query",
                "SELECT COUNT(*) FROM accounting_session WHERE user_name = ? AND started_at >= ?",
                "auth.counter.sql.url",
                postgres.getJdbcUrl(),
                "auth.counter.sql.user",
                postgres.getUsername(),
                "auth.counter.sql.password",
                postgres.getPassword())));
        assertThat(ownQuery.usage(ownQuery.counters().get(0), "alice", "harbour", today))
                .as("a query of one's own with two parameters still runs, over every virtual server")
                .isEqualTo(4);
        UsageCounters connectionOnly = UsageCounters.from(Config.of(Map.of(
                "auth.counter.sql.url", postgres.getJdbcUrl(),
                "auth.counter.sql.user", postgres.getUsername(),
                "auth.counter.sql.password", postgres.getPassword())));
        assertThat(connectionOnly.counters()).isEmpty();
        assertThat(connectionOnly.firstLogin("bob", "default")).isEqualTo(Instant.parse("2027-01-15T06:00:00Z"));

        // the authentication log in the same database (ADR 0058), its table as a server before ADR 0074 made it
        try (Connection c = DriverManager.getConnection(
                        postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
                Statement s = c.createStatement()) {
            s.execute("CREATE TABLE auth_log (id bigserial PRIMARY KEY, authdate timestamptz NOT NULL, nas text NOT"
                    + " NULL, username text, calling_station_id text, reply text NOT NULL, reason text)");
            s.execute("INSERT INTO auth_log (authdate, nas, username, reply)"
                    + " VALUES ('2027-01-15T07:00:00Z', 'edge', 'earlier', 'Access-Accept')");
        }
        try (AuthLog log = AuthLog.from(Config.of(Map.of(
                "auth.log.sql.url", postgres.getJdbcUrl(),
                "auth.log.sql.user", postgres.getUsername(),
                "auth.log.sql.password", postgres.getPassword())))) {
            log.record(new AuthLog.Entry(Instant.parse("2027-01-15T08:00:00Z"), "edge", "alice", "aa", true, null));
            log.record(new AuthLog.Entry(
                    Instant.parse("2027-01-15T08:00:01Z"), "edge", "bob", null, false, "outside Login-Time"));
            log.record(new AuthLog.Entry(
                    Instant.parse("2027-01-15T08:00:02Z"), "harbour", "lobby-aps", "anna", null, true, null));
            Await.until(Duration.ofSeconds(5), "the entries written", () -> log.written() == 3);
            assertThat(log.written()).isEqualTo(3);
        }
        try (Connection c = DriverManager.getConnection(
                        postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
                Statement s = c.createStatement();
                java.sql.ResultSet r =
                        s.executeQuery("SELECT username, virtual_server FROM auth_log ORDER BY authdate")) {
            java.util.List<String> rows = new java.util.ArrayList<>();
            while (r.next()) {
                rows.add(r.getString(1) + " " + r.getString(2));
            }
            assertThat(rows)
                    .as("the column added to the older table, its row default's (ADR 0074, V4)")
                    .containsExactly("earlier default", "alice default", "bob default", "anna harbour");
            s.execute("DELETE FROM auth_log WHERE username IN ('earlier', 'anna')");
        }
        try (Connection c = DriverManager.getConnection(
                        postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
                Statement s = c.createStatement();
                java.sql.ResultSet r =
                        s.executeQuery("SELECT username, reply, reason, nas FROM auth_log ORDER BY authdate")) {
            assertThat(r.next()).isTrue();
            assertThat(r.getString(1) + " " + r.getString(2) + " " + r.getString(3) + " " + r.getString(4))
                    .isEqualTo("alice Access-Accept null edge");
            assertThat(r.next()).isTrue();
            assertThat(r.getString(1) + " " + r.getString(2) + " " + r.getString(3))
                    .isEqualTo("bob Access-Reject outside Login-Time");
        }
    }
}

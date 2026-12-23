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
import io.radiusward.testing.Postgres;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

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

    private Postgres postgres;

    @AfterEach
    void stop() {
        if (postgres != null) {
            postgres.close();
        }
    }

    @Test
    void defaultQueriesOverTheExportedSessions() throws Exception {
        postgres = Postgres.start();
        try (Connection c = postgres.connect();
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
                "auth.counter.sql.url", postgres.url(),
                "auth.counter.sql.user", postgres.user(),
                "auth.counter.sql.password", postgres.password(),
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
                postgres.url(),
                "auth.counter.sql.user",
                postgres.user(),
                "auth.counter.sql.password",
                postgres.password())));
        assertThat(ownQuery.usage(ownQuery.counters().get(0), "alice", "harbour", today))
                .as("a query of one's own with two parameters still runs, over every virtual server")
                .isEqualTo(4);
        UsageCounters connectionOnly = UsageCounters.from(Config.of(Map.of(
                "auth.counter.sql.url", postgres.url(),
                "auth.counter.sql.user", postgres.user(),
                "auth.counter.sql.password", postgres.password())));
        assertThat(connectionOnly.counters()).isEmpty();
        assertThat(connectionOnly.firstLogin("bob", "default")).isEqualTo(Instant.parse("2027-01-15T06:00:00Z"));

        // the authentication log in the same database (ADR 0058), its table as a server before ADR 0074 made it
        try (Connection c = postgres.connect();
                Statement s = c.createStatement()) {
            s.execute("CREATE TABLE auth_log (id bigserial PRIMARY KEY, authdate timestamptz NOT NULL, nas text NOT"
                    + " NULL, username text, calling_station_id text, reply text NOT NULL, reason text)");
            s.execute("INSERT INTO auth_log (authdate, nas, username, reply)"
                    + " VALUES ('2027-01-15T07:00:00Z', 'edge', 'earlier', 'Access-Accept')");
        }
        try (AuthLog log = AuthLog.from(Config.of(Map.of(
                "auth.log.sql.url", postgres.url(),
                "auth.log.sql.user", postgres.user(),
                "auth.log.sql.password", postgres.password())))) {
            log.record(new AuthLog.Entry(Instant.parse("2027-01-15T08:00:00Z"), "edge", "alice", "aa", true, null));
            log.record(new AuthLog.Entry(
                    Instant.parse("2027-01-15T08:00:01Z"), "edge", "bob", null, false, "outside Login-Time"));
            log.record(new AuthLog.Entry(
                    Instant.parse("2027-01-15T08:00:02Z"), "harbour", "lobby-aps", "anna", null, true, null));
            log.record(new AuthLog.Entry(
                    Instant.parse("2027-01-15T08:00:03Z"),
                    "harbour",
                    "core-sw",
                    "dave",
                    "10.8.0.14",
                    false,
                    "TACACS+ authorization of reload: denied by line 9",
                    AuthLog.TACACS,
                    "reload"));
            log.record(new AuthLog.Entry(
                    Instant.parse("2027-01-15T08:00:04Z"),
                    "default",
                    "edge",
                    "erin",
                    null,
                    false,
                    "wrong password",
                    AuthLog.RADIUS,
                    null,
                    "PAP",
                    "Ethernet"));
            log.record(new AuthLog.Entry(
                    Instant.parse("2027-01-15T08:00:05Z"),
                    "default",
                    "edge",
                    "fiona",
                    null,
                    true,
                    null,
                    AuthLog.RADIUS,
                    null,
                    "PEAP",
                    null,
                    "sql",
                    "staff,vpn",
                    "VLAN 120",
                    true));
            log.record(new AuthLog.Entry(
                    Instant.parse("2027-01-15T08:00:06Z"),
                    "default",
                    "edge",
                    "gina",
                    "84-63-B0-E4-B2-BA",
                    false,
                    "wrong password",
                    AuthLog.RADIUS,
                    null,
                    "PEAP",
                    "Wireless-802.11",
                    "sql",
                    null,
                    null,
                    null,
                    "GigabitEthernet1/0/12",
                    "A4-83-E7-00-11-22:staff"));
            Await.until(Duration.ofSeconds(5), "the entries written", () -> log.written() == 7);
            assertThat(log.written()).isEqualTo(7);

            // traces beside the log (ADR 0052, amended): kept 7 days, the older ones removed by the writer
            assertThat(log.keepsTraces()).isTrue();
            String steps = "[{\"stage\":\"request\",\"text\":\"request: User-Name = gina\"},"
                    + "{\"stage\":\"decision\",\"text\":\"wrong password\"}]";
            assertThat(log.trace(new Tracer.Row(
                            Instant.now().minus(Duration.ofDays(8)),
                            "default",
                            "t1",
                            "old",
                            null,
                            "edge",
                            "Access-Reject",
                            10,
                            "User-Name = old",
                            steps,
                            null)))
                    .isTrue();
            assertThat(log.trace(new Tracer.Row(
                            Instant.now(),
                            "harbour",
                            "t2",
                            "gina",
                            "84-63-B0-E4-B2-BA",
                            "edge",
                            "Access-Reject",
                            1234,
                            "User-Name = gina",
                            steps,
                            null,
                            "eq7f2",
                            3,
                            "tacacs")))
                    .isTrue();
            Await.until(Duration.ofSeconds(10), "the recent trace kept, the old one removed", () -> {
                try (Connection c = postgres.connect();
                        Statement s = c.createStatement();
                        java.sql.ResultSet r =
                                s.executeQuery("SELECT string_agg(username, ',' ORDER BY id) FROM" + " auth_trace")) {
                    return r.next() && "gina".equals(r.getString(1));
                } catch (java.sql.SQLException e) {
                    return false;
                }
            });
        }
        try (Connection c = postgres.connect();
                Statement s = c.createStatement();
                java.sql.ResultSet r =
                        s.executeQuery("SELECT username, virtual_server FROM auth_log ORDER BY authdate")) {
            java.util.List<String> rows = new java.util.ArrayList<>();
            while (r.next()) {
                rows.add(r.getString(1) + " " + r.getString(2));
            }
            assertThat(rows)
                    .as("the column added to the older table, its row default's (ADR 0074, V4)")
                    .containsExactly(
                            "earlier default",
                            "alice default",
                            "bob default",
                            "anna harbour",
                            "dave harbour",
                            "erin default",
                            "fiona default",
                            "gina default");
            try (java.sql.ResultSet p = s.executeQuery(
                    "SELECT username, protocol, coalesce(command, '-') FROM auth_log ORDER BY authdate")) {
                java.util.List<String> kinds = new java.util.ArrayList<>();
                while (p.next()) {
                    kinds.add(p.getString(1) + " " + p.getString(2) + " " + p.getString(3));
                }
                assertThat(kinds)
                        .as("protocol and command added too: older rows and RADIUS logins radius, a TACACS+ command")
                        .containsExactly(
                                "earlier radius -",
                                "alice radius -",
                                "bob radius -",
                                "anna radius -",
                                "dave tacacs reload",
                                "erin radius -",
                                "fiona radius -",
                                "gina radius -");
            }
            try (java.sql.ResultSet d = s.executeQuery("SELECT coalesce(server_id::text, '-'), coalesce(method, '-'),"
                    + " coalesce(nas_port_type, '-') FROM auth_log WHERE username IN ('earlier', 'erin')"
                    + " ORDER BY authdate")) {
                java.util.List<String> details = new java.util.ArrayList<>();
                while (d.next()) {
                    details.add(d.getString(1) + " " + d.getString(2) + " " + d.getString(3));
                }
                assertThat(details)
                        .as(
                                "which server answered (server.id, here 1), the method and the port type; an older row none")
                        .containsExactly("- - -", "1 PAP Ethernet");
            }
            try (java.sql.ResultSet d = s.executeQuery("SELECT username, coalesce(store, '-'), coalesce(groups, '-'),"
                    + " coalesce(reply_summary, '-') || ' ' || coalesce(one_time_code::text, '-') FROM auth_log"
                    + " WHERE username IN ('earlier', 'erin', 'fiona')"
                    + " ORDER BY authdate")) {
                java.util.List<String> decided = new java.util.ArrayList<>();
                while (d.next()) {
                    decided.add(d.getString(1) + " " + d.getString(2) + " " + d.getString(3) + " " + d.getString(4));
                }
                assertThat(decided)
                        .as("the store, groups and reply summary added to the older table; written when known")
                        .containsExactly("earlier - - - -", "erin - - - -", "fiona sql staff,vpn VLAN 120 true");
            }
            try (java.sql.ResultSet w = s.executeQuery("SELECT username, coalesce(nas_port_id, '-'),"
                    + " coalesce(called_station_id, '-') FROM auth_log WHERE username IN ('earlier', 'fiona', 'gina')"
                    + " ORDER BY authdate")) {
                java.util.List<String> where = new java.util.ArrayList<>();
                while (w.next()) {
                    where.add(w.getString(1) + " " + w.getString(2) + " " + w.getString(3));
                }
                assertThat(where)
                        .as("where the device connected: added to the older table, written when the request named it")
                        .containsExactly(
                                "earlier - -", "fiona - -", "gina GigabitEthernet1/0/12 A4-83-E7-00-11-22:staff");
            }
            try (java.sql.ResultSet t =
                    s.executeQuery("SELECT server_id, virtual_server, condition_id, decision, micros,"
                            + " calling_station_id, steps->1->>'stage', steps->1->>'text', conversation, round,"
                            + " protocol FROM auth_trace")) {
                t.next();
                assertThat(t.getInt(1)).as("which server traced it").isEqualTo(1);
                assertThat(t.getString(2) + " " + t.getString(3) + " " + t.getString(4) + " " + t.getLong(5) + " "
                                + t.getString(6))
                        .isEqualTo("harbour t2 Access-Reject 1234 84-63-B0-E4-B2-BA");
                assertThat(t.getString(7) + ": " + t.getString(8))
                        .as("the steps as JSON a reader takes apart")
                        .isEqualTo("decision: wrong password");
                assertThat(t.getString(9) + " round " + t.getInt(10))
                        .as("an EAP login's rounds read together")
                        .isEqualTo("eq7f2 round 3");
                assertThat(t.getString(11)).as("RADIUS or TACACS+").isEqualTo("tacacs");
            }
            try (java.sql.ResultSet x = s.executeQuery(
                    "SELECT count(*) FROM pg_indexes WHERE tablename = 'auth_log' AND indexname = 'auth_log_authdate'")) {
                x.next();
                assertThat(x.getInt(1)).as("searched by time: indexed").isEqualTo(1);
            }
            s.execute("DELETE FROM auth_log WHERE username IN ('earlier', 'anna', 'dave', 'erin', 'fiona', 'gina')");
        }
        try (Connection c = postgres.connect();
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

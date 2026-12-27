/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import io.radiusward.testing.Await;
import io.radiusward.testing.Postgres;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.Test;

/** The authentication log's index by user, built beside the log's writing. Skipped without Docker. */
class AuthLogIndexIT {

    private static final String VALID =
            "SELECT count(*) FROM pg_index WHERE indexrelid = to_regclass('%s') AND indisvalid";

    @Test
    void theFirstEntryWrittenBuildsIt() throws Exception {
        try (Postgres postgres = Postgres.start();
                Connection c = postgres.connect()) {
            try (Statement s = c.createStatement()) {
                s.execute("CREATE SCHEMA audit");
            }
            for (String table : new String[] {"auth_log", "audit.logins"}) {
                try (AuthLog log = AuthLog.from(Config.of(Map.of(
                        "auth.log.sql.url", postgres.url(),
                        "auth.log.sql.user", postgres.user(),
                        "auth.log.sql.password", postgres.password(),
                        "auth.log.sql.table", table)))) {
                    log.record(new AuthLog.Entry(Instant.now(), "ap-1", "gina", null, true, null));
                    String index = table.equals("auth_log") ? "auth_log_user_login" : "audit.audit_logins_user_login";
                    Await.until(Duration.ofSeconds(20), "index " + index, () -> number(c, VALID.formatted(index)) == 1);
                }
                assertThat(number(c, "SELECT count(*) FROM " + table))
                        .as("the entry that started it, written once the log is closed")
                        .isEqualTo(1);
            }
        }
    }

    @Test
    void oneHalfBuiltIsBuiltAgainAndAnotherServersIsLeftToIt() throws Exception {
        try (Postgres postgres = Postgres.start();
                Connection c = postgres.connect();
                Statement s = c.createStatement()) {
            s.execute("CREATE TABLE auth_log (username text, reply text, authdate timestamptz)");
            s.execute("CREATE INDEX auth_log_user_login ON auth_log (username)");
            s.execute("UPDATE pg_index SET indisvalid = false WHERE indexrelid = 'auth_log_user_login'::regclass");
            Properties p = new Properties();
            p.setProperty("user", postgres.user());
            p.setProperty("password", postgres.password());
            AuthLogIndex index = new AuthLogIndex(postgres.url(), p, "auth_log");

            s.execute("SELECT pg_advisory_lock(hashtextextended('auth_log_user_login', 58))");
            index.start().join(20_000);
            assertThat(number(c, VALID.formatted("auth_log_user_login")))
                    .as("another server is building it")
                    .isZero();

            s.execute("SELECT pg_advisory_unlock_all()");
            index.start().join(20_000);
            assertThat(number(c, VALID.formatted("auth_log_user_login"))).isEqualTo(1);
            assertThat(number(
                            c,
                            "SELECT count(*) FROM pg_indexes WHERE indexname = 'auth_log_user_login'"
                                    + " AND indexdef LIKE '%(lower(username), reply, authdate DESC)'"))
                    .isEqualTo(1);
        }
    }

    private static long number(Connection c, String sql) {
        try (Statement s = c.createStatement();
                ResultSet r = s.executeQuery(sql)) {
            r.next();
            return r.getLong(1);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }
}

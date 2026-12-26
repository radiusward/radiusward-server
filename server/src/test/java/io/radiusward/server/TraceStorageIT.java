/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import io.radiusward.common.management.PrometheusWriter;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.testing.Postgres;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/**
 * Traces kept in PostgreSQL beside the authentication log (ADR 0052, amended): a NUL in a request fails no batch,
 * traces finished just before the server stops are written, and the metrics count them. Skipped without Docker.
 */
class TraceStorageIT {

    @Test
    void tracesWithANulAreKeptAndThoseFinishedAtTheStopAreWritten() throws Exception {
        try (Postgres postgres = Postgres.start()) {
            Tracer tracer = new Tracer(HandlerFixture.DICTIONARY, List.of(), System::currentTimeMillis);
            tracer.add(Tracer.Kind.NAS, TracerTest.NAS.name(), Duration.ofMinutes(15));
            String metrics;
            try (AuthLog log = AuthLog.from(Config.of(Map.of(
                    "auth.log.sql.url", postgres.url(),
                    "auth.log.sql.user", postgres.user(),
                    "auth.log.sql.password", postgres.password())))) {
                tracer.store(log::trace);
                for (String user : List.of("gi\0na", "otto", "ute")) {
                    RadiusPacket request = TracerTest.request(user, "84-63-B0-E4-B2-BA");
                    Tracer.Trace trace = tracer.start(request, TracerTest.NAS);
                    trace.because("wrong password for " + user);
                    tracer.finish(
                            trace, request, TracerTest.NAS, AccessHandler.REJECT, new UnsafeBuffer(new byte[20]), 0);
                }
                // closed at once: what is queued is still written
                log.close();
                PrometheusWriter w = new PrometheusWriter();
                log.writeMetrics(w, "1");
                metrics = w.finish();
            }
            try (Connection c = postgres.connect();
                    Statement s = c.createStatement();
                    ResultSet r = s.executeQuery("SELECT string_agg(username, ',' ORDER BY id),"
                            + " bool_and(steps::text NOT LIKE '%\\\\u0000%') FROM auth_trace")) {
                assertThat(r.next()).isTrue();
                assertThat(r.getString(1)).isEqualTo("gi\uFFFDna,otto,ute");
                assertThat(r.getBoolean(2)).isTrue();
            }
            assertThat(metrics)
                    .contains("radiusward_server_trace_rows_total{server=\"1\",result=\"written\"} 3")
                    .contains("radiusward_server_trace_rows_total{server=\"1\",result=\"dropped\"} 0");
        }
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.management.PrometheusWriter;
import java.time.Duration;
import java.time.Instant;
import java.util.Properties;
import org.junit.jupiter.api.Test;

/** ADR 0052, amended: a full queue and a failing database lose traces, never a worker's time, and both are counted. */
class TraceStoreTest {

    private static Tracer.Row row(String user) {
        return new Tracer.Row(
                Instant.now(),
                "default",
                null,
                user,
                null,
                "edge",
                "Access-Reject",
                10,
                "User-Name = " + user,
                "[]",
                null);
    }

    @Test
    void aFullQueueAndAFailingDatabaseAreCountedAsDropped() {
        // nothing listens on port 1: the connection is refused at once
        TraceStore store = new TraceStore(
                "jdbc:postgresql://127.0.0.1:1/none?connectTimeout=1",
                new Properties(),
                1,
                "auth_trace",
                Duration.ofDays(7));
        for (int i = 0; i < TraceStore.CAPACITY; i++) {
            assertThat(store.offer(row("u" + i))).isTrue();
        }
        assertThat(store.offer(row("one-too-many")))
                .as("the queue is full: refused, not waited for")
                .isFalse();
        assertThat(store.dropped()).isEqualTo(1);

        store.write();
        assertThat(store.dropped())
                .as("the database refused: the batch is lost and counted")
                .isEqualTo(1 + TraceStore.CAPACITY);
        assertThat(store.offer(row("after"))).as("the queue has room again").isTrue();

        PrometheusWriter w = new PrometheusWriter();
        store.writeMetrics(w, "1");
        assertThat(w.finish())
                .contains("radiusward_server_trace_rows_total{server=\"1\",result=\"written\"} 0")
                .contains("radiusward_server_trace_rows_total{server=\"1\",result=\"dropped\"} "
                        + (1 + TraceStore.CAPACITY));
    }

    @Test
    void theTableNameShapesEveryStatement() {
        assertThat(TraceStore.CREATE_TABLE.formatted("logs.auth_trace", "logs_auth_trace"))
                .contains("CREATE TABLE IF NOT EXISTS logs.auth_trace (")
                .contains("CREATE INDEX IF NOT EXISTS logs_auth_trace_traced_at ON logs.auth_trace (traced_at)");
    }
}

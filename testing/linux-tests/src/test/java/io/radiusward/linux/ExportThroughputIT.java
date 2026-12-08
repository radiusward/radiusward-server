/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.linux;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Catch-up rate of the PostgreSQL sink per storage variant (the P3.4 benchmark matrix, part that changes the write
 * path): a backlog of 90 s of intake (3k requests/s, about 95 MB of log) is built with PostgreSQL down, then drained.
 * The drain is timed by the exporting member's own counters, read every ~100 ms from inside its container: from its
 * first rows written to a lag of 0. Until 2026-12-08 the clock started with PostgreSQL and the backlog was 20 s: the
 * exporter's reconnect back-off and a one-second poll then outweighed the writing, and the variants' 3 and 7 s
 * swapped from night to night. The log must drain faster than it grew. Prints the rates, bytes per row and table sizes.
 */
@Epic("Export")
@Feature("Export throughput")
@Link(
        name = "ADR 0018",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0018-storage-model.md")
class ExportThroughputIT {

    private static final Duration INTAKE = Duration.ofSeconds(90);

    /** {@code vendor}: the load's NAS add these presets' attributes ({@code radclient load --vendor}), else none. */
    private record Variant(String name, String mode, String attributes, String vendor) {}

    /** One reading of the exporting member's counters, with the time it was taken. */
    private record Sample(long nanos, double rows, double lagBytes) {}

    private static Sample sample(ContainerCluster cluster, ContainerCluster.Member member) {
        String metrics = cluster.quickMetrics(member);
        return new Sample(
                System.nanoTime(),
                ContainerCluster.metric(metrics, "radiusward_export_rows_total"),
                ContainerCluster.metric(metrics, "radiusward_export_lag_bytes"));
    }

    @Test
    void backlogDrainsFasterThanIntake() {
        Results results = new Results("export throughput");
        List<String> table = new ArrayList<>(); // rows of the variants measured, reported even if a later one fails
        try {
            List<Variant> variants = List.of(
                    new Variant("sessions", "sessions", "json", null),
                    new Variant("events, residual json", "sessions+events", "json", null),
                    new Variant("events, raw bytes", "sessions+events", "raw", null),
                    new Variant("events, typed columns only", "sessions+events", "none", null),
                    // the load above has only attributes with columns: an empty residual; real gateways send many
                    new Variant("events, residual json, vendor attributes", "sessions+events", "json", "cisco-bng"));
            for (Variant v : variants) {
                try (ContainerCluster cluster = new ContainerCluster(
                        "export-throughput-" + v.mode().replace('+', '-') + "-" + v.attributes()
                                + (v.vendor() == null ? "" : "-" + v.vendor()),
                        ContainerCluster.Options.defaults()
                                .postgres(true)
                                .env("RADIUSWARD_SINK_PG_MODE", v.mode())
                                .env("RADIUSWARD_SINK_PG_ATTRIBUTES", v.attributes()))) {
                    cluster.start();
                    cluster.stopPostgres();
                    LoadResult load = cluster.load(10, 15_000, 3000, INTAKE, "/tmp/acks.csv", 0, v.vendor());
                    assertThat(load.failed()).isZero();
                    ContainerCluster.SinkRow sink = cluster.sinks().get("pg");
                    long backlog = sink.lagBytes();
                    ContainerCluster.Member exporting = cluster.nodes().get(sink.owner());

                    long postgresStarted = System.nanoTime();
                    cluster.startPostgres();
                    Sample first = null;
                    Sample last = sample(cluster, exporting);
                    long deadline = postgresStarted + Duration.ofMinutes(5).toNanos();
                    while (last.lagBytes() > 0 && System.nanoTime() < deadline) {
                        ContainerCluster.sleep(100);
                        last = sample(cluster, exporting);
                        if (first == null && last.rows() > 0) {
                            first = last; // the first batch is written: the reconnect is behind us
                        }
                    }
                    assertThat(last.lagBytes())
                            .as(v.name() + ": caught up within 5 minutes")
                            .isZero();
                    assertThat(first).as(v.name() + ": rows written").isNotNull();
                    double seconds = Math.max(0.1, (last.nanos() - first.nanos()) / 1e9);
                    double rowsPerSecond = (last.rows() - first.rows()) / seconds;
                    double drainBytesPerSecond = first.lagBytes() / seconds;
                    double intakeBytesPerSecond = backlog / (double) INTAKE.toSeconds();
                    double reconnect = (first.nanos() - postgresStarted) / 1e9;

                    long sessions = Long.parseLong(cluster.psql("SELECT count(*) FROM accounting_session"));
                    long events = Long.parseLong(cluster.psql("SELECT count(*) FROM accounting_event"));
                    long eventBytes = Long.parseLong(cluster.psql("SELECT pg_total_relation_size('accounting_event')"
                            + " + coalesce((SELECT sum(pg_total_relation_size(inhrelid)) FROM pg_inherits"
                            + " WHERE inhparent = 'accounting_event'::regclass), 0)"));
                    long sessionBytes =
                            Long.parseLong(cluster.psql("SELECT pg_total_relation_size('accounting_session')"));
                    table.add(String.format(
                            "| %s | %.1f MB | %.1f s | %.1f s | %.0f rows/s | %.1f MB/s (%.1f×) | %d / %d | %s | %s |",
                            v.name(),
                            backlog / 1e6,
                            reconnect,
                            seconds,
                            rowsPerSecond,
                            drainBytesPerSecond / 1e6,
                            drainBytesPerSecond / intakeBytesPerSecond,
                            sessions,
                            events,
                            events == 0 ? "-" : (eventBytes / events) + " B",
                            (sessionBytes / Math.max(1, sessions)) + " B"));
                    assertThat(drainBytesPerSecond)
                            .as(v.name() + ": the log drains faster than it grew during the intake")
                            .isGreaterThan(intakeBytesPerSecond);
                    assertThat(cluster.verifyExport("/tmp/acks.csv").getStdout())
                            .contains("lost=0");
                    assertThat(sessions + events).isPositive();
                }
            }
        } finally {
            results.line("| variant | backlog | until the first rows | drain time | drain rate | log drained"
                    + " (× intake) | sessions / events | bytes per event row | bytes per session row |");
            results.line("|---|---|---|---|---|---|---|---|---|");
            table.forEach(results::line);
            results.attach();
        }
    }
}

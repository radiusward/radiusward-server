/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.file;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.export.AccountingSink;
import io.radiusward.export.AccountingSinkContract;
import io.radiusward.export.Attributes;
import io.radiusward.export.Batch;
import io.radiusward.export.ExportEvent;
import io.radiusward.export.SessionSnapshot;
import io.radiusward.export.SinkContext;
import io.radiusward.radius.dictionary.DictionaryLoader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class FileSinkTest extends AccountingSinkContract {

    private static final Attributes ATTRIBUTES = new Attributes(DictionaryLoader.loadBundled());

    @TempDir
    Path dir;

    @Override
    protected AccountingSink openSink() throws Exception {
        FileSink sink = new FileSink();
        sink.open(context("sessions+events"));
        return sink;
    }

    private SinkContext context(String mode) {
        return new SinkContext("archive", 2, Map.of("dir", dir.toString(), "mode", mode), ATTRIBUTES);
    }

    private static Batch batch(long epoch, long from, long to, int n) {
        ExportEvent event = new ExportEvent(
                new UUID(n, n),
                to,
                1_780_000_000_000L,
                7,
                1,
                new UUID(1, 1),
                "s1",
                3,
                ExportEvent.EventOutcome.APPLIED,
                60L,
                null,
                10,
                20,
                new byte[] {1, 7, 'a', 'l', 'i', 'c', 'e', 50, 6, 'm', 's', '-', '1'});
        SessionSnapshot session = new SessionSnapshot(
                new UUID(1, 1),
                to,
                7,
                "s1",
                SessionSnapshot.State.ACTIVE,
                SessionSnapshot.CloseCause.NONE,
                3,
                60L,
                10,
                20,
                1_780_000_000_000L,
                null,
                null,
                new byte[] {1, 7, 'a', 'l', 'i', 'c', 'e'});
        return new Batch("archive", epoch, from, to, 1_780_000_000_000L, List.of(event), List.of(session));
    }

    private List<String> lines() throws Exception {
        try (Stream<Path> files = Files.list(dir)) {
            return files.filter(p -> p.toString().endsWith(".jsonl"))
                    .sorted()
                    .flatMap(p -> {
                        try {
                            return Files.readAllLines(p).stream();
                        } catch (java.io.IOException e) {
                            throw new java.io.UncheckedIOException(e);
                        }
                    })
                    .toList();
        }
    }

    @Test
    void writesJsonLinesAndResumesFromTheStoredPosition() throws Exception {
        FileSink sink = new FileSink();
        sink.open(context("sessions+events"));
        assertThat(sink.storedPosition()).isEqualTo(-1);
        sink.write(batch(1, 0, 100, 1));
        sink.write(batch(1, 100, 200, 2));
        sink.close();

        assertThat(lines()).hasSize(4);
        assertThat(lines().get(0))
                .startsWith("{\"type\":\"event\",\"event_id\":\"00000000-0000-0001-0000-000000000001\"")
                .contains("\"user_name\":\"alice\"")
                .contains("\"acct_multi_session_id\":\"ms-1\"")
                .contains("\"outcome\":\"applied\"")
                .contains("\"attributes\":null");
        assertThat(lines().get(1)).startsWith("{\"type\":\"session\"").contains("\"version\":100");

        FileSink again = new FileSink();
        again.open(context("sessions+events"));
        assertThat(again.storedPosition()).isEqualTo(200);
        again.close();
    }

    /** TACACS+ accounting records (ADR 0070): a line each, in every storage mode. */
    @Test
    void tacacsRecordsAreLinesInEveryMode() throws Exception {
        io.radiusward.export.TacacsRecord record = new io.radiusward.export.TacacsRecord(
                new java.util.UUID(9, 9),
                300,
                1_767_225_600_000L,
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
                java.util.List.of("task_id=7", "cmd=show version <cr>"));
        FileSink sink = new FileSink();
        sink.open(context("sessions"));
        sink.write(new io.radiusward.export.Batch(
                "audit", 1, 200, 300, 1, java.util.List.of(), java.util.List.of(), java.util.List.of(record)));
        sink.close();
        assertThat(lines()).hasSize(1);
        assertThat(lines().get(0))
                .startsWith("{\"type\":\"tacacs\",\"event_id\":\"00000000-0000-0009-0000-000000000009\"")
                .contains("\"record\":\"stop\"")
                .contains("\"task_id\":\"7\"")
                .endsWith("\"arguments\":[\"task_id=7\",\"cmd=show version <cr>\"]}");
    }

    @Test
    void anUnconfirmedTailIsCutOffOnOpen() throws Exception {
        FileSink sink = new FileSink();
        sink.open(context("sessions"));
        sink.write(batch(1, 0, 100, 1));
        sink.close();
        Path file;
        try (Stream<Path> files = Files.list(dir)) {
            file = files.filter(p -> p.toString().endsWith(".jsonl"))
                    .findFirst()
                    .orElseThrow();
        }
        Files.writeString(file, "{\"type\":\"session\",\"half", java.nio.file.StandardOpenOption.APPEND);

        FileSink again = new FileSink();
        again.open(context("sessions"));
        again.write(batch(1, 100, 200, 2));
        again.close();
        assertThat(lines()).hasSize(2).allSatisfy(l -> assertThat(l).endsWith("}"));
        assertThat(lines()).noneMatch(l -> l.contains("half"));
    }
}

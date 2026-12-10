/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.radius.dictionary.DictionaryLoader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * What the sinks store, pinned: the canonical attribute JSON (format version 1) of every vendor fixture, and an event
 * and a session record as the file and Kafka sinks write them. Rows already written stay readable only while this
 * does not change; a change is a new format version (ADR 0018), not an edit. {@code -Dgolden.update=true} writes
 * {@code export-format.golden} anew, for review.
 */
class ExportFormatGoldenTest {

    private static final Path FIXTURES = Path.of("../radius-codec/src/test/resources/fixtures");
    private static final Path GOLDEN = Path.of("src/test/resources/export-format.golden");
    private static final Attributes ATTRIBUTES = new Attributes(DictionaryLoader.loadBundled());

    /** The attribute section of a fixture's packet: its {@code packet:} line, after the 20-byte header. */
    private static byte[] attributes(Path fixture) throws Exception {
        String hex = Files.readAllLines(fixture, StandardCharsets.UTF_8).stream()
                .filter(l -> l.startsWith("packet:"))
                .findFirst()
                .orElseThrow()
                .substring("packet:".length())
                .trim();
        byte[] packet = HexFormat.of().parseHex(hex);
        return java.util.Arrays.copyOfRange(packet, 20, packet.length);
    }

    @Test
    void theStoredFormatsStayAsWritten() throws Exception {
        List<String> lines = new ArrayList<>();
        lines.add("# attribute JSON, format " + Attributes.JSON_FORMAT + ", per vendor fixture");
        List<Path> fixtures;
        try (Stream<Path> files = Files.walk(FIXTURES)) {
            fixtures = files.filter(p -> p.toString().endsWith(".fixture"))
                    .sorted()
                    .toList();
        }
        assertThat(fixtures).as("vendor fixtures").hasSizeGreaterThan(20);
        for (Path fixture : fixtures) {
            lines.add(FIXTURES.relativize(fixture) + " " + ATTRIBUTES.json(attributes(fixture), Set.of()));
        }

        byte[] cisco = attributes(FIXTURES.resolve("cisco/interim.fixture"));
        lines.add("# an event and a session record, as the file and Kafka sinks write them");
        lines.add(ExportJson.event(
                new ExportEvent(
                        new UUID(1, 1),
                        4096,
                        1_767_225_600_000L,
                        3,
                        1,
                        new UUID(2, 2),
                        "s-1",
                        3,
                        ExportEvent.EventOutcome.APPLIED,
                        600L,
                        1_767_225_599L,
                        1000,
                        2000,
                        cisco,
                        "aa:bb:cc:dd:ee:ff"),
                ATTRIBUTES));
        lines.add(ExportJson.session(
                new SessionSnapshot(
                        new UUID(2, 2),
                        4096,
                        3,
                        "s-1",
                        SessionSnapshot.State.STOPPED,
                        SessionSnapshot.CloseCause.STOP,
                        2,
                        900L,
                        5000,
                        9000,
                        1_767_225_600_000L,
                        1_767_225_000_000L,
                        1_767_225_590_000L,
                        cisco),
                ATTRIBUTES));
        lines.add("# a TACACS+ accounting record (ADR 0070)");
        lines.add(ExportJson.tacacs(new TacacsRecord(
                new UUID(3, 3),
                8192,
                1_767_225_600_000L,
                1001,
                1,
                TacacsRecord.STOP,
                "alice",
                "tty0",
                "192.0.2.9",
                15,
                6,
                1,
                1,
                java.util.List.of(
                        "task_id=4321",
                        "stop_time=1767225600",
                        "elapsed_time=300",
                        "service=shell",
                        "cmd=show running-config <cr>",
                        "timezone*UTC"))));
        String text = String.join("\n", lines) + "\n";
        if (Boolean.getBoolean("golden.update")) {
            Files.writeString(GOLDEN, text, StandardCharsets.UTF_8);
        }
        assertThat(text).isEqualTo(Files.readString(GOLDEN, StandardCharsets.UTF_8));
    }
}

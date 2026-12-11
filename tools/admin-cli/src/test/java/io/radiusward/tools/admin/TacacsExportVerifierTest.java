/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.admin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.export.ExportedSessions;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code admin verify-export --tacacs-ack-log}: acknowledged TACACS+ records exported, none twice (ADR 0070). */
class TacacsExportVerifierTest {

    static final int DEVICE = 1001;

    @TempDir
    Path dir;

    /** An ack log of {@code radclient tacacs load}: the attempts of five tasks. */
    static Path acks(Path dir) throws Exception {
        return Files.write(
                dir.resolve("tacacs-acks.csv"),
                List.of(
                        "task_id,index,record,acked,attempt,latency_ms",
                        "ok,0,start,1,1,2",
                        "ok,1,watchdog,0,1,5000", // no answer, then acknowledged
                        "ok,1,watchdog,1,2,3",
                        "ok,2,stop,1,1,2",
                        "lost,0,start,1,1,2",
                        "lost,1,stop,1,1,2",
                        "twice,0,start,1,1,2",
                        "unanswered,0,start,0,1,5000", // committed after the device gave up: may be there
                        "unanswered,1,stop,0,1,5000", // or not
                        "missing,0,start,1,1,2"));
    }

    /** What a store holds, per task. */
    static final Map<String, List<String>> STORED = Map.of(
            "ok", List.of("start", "watchdog", "stop"),
            "lost", List.of("start"),
            "twice", List.of("start", "start"),
            "unanswered", List.of("start"));

    /** {@link #STORED} as a sink's records, the event ids made up, for the tests against real stores. */
    static List<io.radiusward.export.TacacsRecord> records() {
        List<io.radiusward.export.TacacsRecord> records = new java.util.ArrayList<>();
        long position = 0;
        for (String task : List.of("ok", "lost", "twice", "unanswered")) {
            for (String type : STORED.get(task)) {
                position += 64;
                int flags = switch (type) {
                    case "start" -> io.radiusward.export.TacacsRecord.START;
                    case "stop" -> io.radiusward.export.TacacsRecord.STOP;
                    default -> io.radiusward.export.TacacsRecord.WATCHDOG;
                };
                records.add(new io.radiusward.export.TacacsRecord(
                        new UUID(0x7ac, position),
                        position,
                        System.currentTimeMillis(),
                        DEVICE,
                        1,
                        flags,
                        "load",
                        "tty0",
                        "",
                        1,
                        6,
                        1,
                        1,
                        List.of("task_id=" + task, "service=shell")));
            }
        }
        return records;
    }

    /** What the command line prints for {@link #acks}' log against a store holding {@link #records()}. */
    static void assertOutput(String out, String where) {
        assertThat(out)
                .contains("lost lost: 1 acknowledged stop not in " + where)
                .contains("lost twice: 2 start in " + where + ", 1 sent: stored more than once")
                .contains("lost missing: 1 acknowledged start not in " + where)
                .doesNotContain("lost ok")
                .doesNotContain("lost unanswered")
                .contains("records=7")
                .contains("lost=3");
    }

    private static ExportedSessions store(Map<String, List<String>> stored) {
        return new ExportedSessions() {
            @Override
            public Stored session(UUID sessionKey) {
                return null;
            }

            @Override
            public List<String> tacacsRecords(int deviceId, String taskId) {
                return deviceId == DEVICE ? stored.getOrDefault(taskId, List.of()) : List.of();
            }

            @Override
            public void close() {}
        };
    }

    @Test
    void findsLostAndDuplicatedRecordsAndAllowsUnacknowledgedOnes() throws Exception {
        AckVerifier.Report report = TacacsExportVerifier.verify(acks(dir), DEVICE, store(STORED), "the store");
        assertThat(report.sessions()).as("acknowledged records").isEqualTo(7);
        assertThat(report.lost())
                .containsExactlyInAnyOrder(
                        "lost: 1 acknowledged stop not in the store",
                        "twice: 2 start in the store, 1 sent: stored more than once",
                        "missing: 1 acknowledged start not in the store");

        AckVerifier.Report otherDevice = TacacsExportVerifier.verify(acks(dir), 7, store(STORED), "the store");
        assertThat(otherDevice.lost())
                .as("another device's tasks are not these")
                .hasSize(7);
    }

    @Test
    void anEmptyLogHasNothingToCheck() throws Exception {
        Path empty = Files.writeString(dir.resolve("empty.csv"), "");
        assertThat(TacacsExportVerifier.verify(empty, DEVICE, store(Map.of()), "x")
                        .ok())
                .isTrue();
    }

    @Test
    void aRadiusAckLogIsRefused() throws Exception {
        Path radius = Files.write(
                dir.resolve("acks.csv"),
                List.of("session_id,status,session_time,acked,attempts,latency_ms", "s-1,1,0,1,1,1"));
        assertThatThrownBy(() -> TacacsExportVerifier.verify(radius, DEVICE, store(STORED), "x"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("not an ack log of radclient tacacs load");
        assertThat(TacacsExportVerifier.ACK_LOG_HEADER)
                .as("the header radclient writes")
                .isEqualTo(Files.readAllLines(acks(dir)).getFirst());
    }

    @Test
    void aStoreWithoutTacacsReadBackSaysSo() throws Exception {
        ExportedSessions sessionsOnly = new ExportedSessions() {
            @Override
            public Stored session(UUID sessionKey) {
                return null;
            }

            @Override
            public void close() {}
        };
        assertThatThrownBy(() -> TacacsExportVerifier.verify(acks(dir), DEVICE, sessionsOnly, "x"))
                .isInstanceOf(UnsupportedOperationException.class)
                .hasMessageContaining("TACACS+ records cannot be read back");
    }

    @Test
    void theCommandLineTakesNoClusterAndNoSessionLog() {
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        PrintStream e = new PrintStream(err, true, StandardCharsets.UTF_8);
        assertThat(AdminMain.run(
                        new String[] {
                            "verify-export",
                            "--jdbc-url",
                            "jdbc:x",
                            "--tacacs-ack-log",
                            "a.csv",
                            "--nas-id",
                            "1",
                            "--members",
                            "h0"
                        },
                        System.out,
                        e))
                .isEqualTo(AdminMain.EXIT_USAGE);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("--tacacs-ack-log: without --members and --ack-log");
        assertThat(AdminMain.run(
                        new String[] {"verify-export", "--jdbc-url", "jdbc:x", "--tacacs-ack-log", "a.csv"},
                        System.out,
                        e))
                .isEqualTo(AdminMain.EXIT_USAGE);
    }
}

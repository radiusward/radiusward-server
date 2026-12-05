/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.admin;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.export.ExportedSessions;
import io.radiusward.protocol.SessionStatus;
import io.radiusward.server.EventKeys;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** verify-export against any sink that can be read back, and its command line; no store needed. */
class SinkExportVerifierTest {

    private static final int NAS = 7;

    @TempDir
    Path dir;

    static UUID key(String sessionId) {
        EventKeys keys = new EventKeys();
        UnsafeBuffer id = new UnsafeBuffer(sessionId.getBytes(StandardCharsets.US_ASCII));
        keys.compute(NAS, 0, 0, 0, 0, 0, 0, id, 0, id.capacity());
        return new UUID(keys.sessionHi(), keys.sessionLo());
    }

    static Path acks(Path dir) throws Exception {
        return Files.write(
                dir.resolve("acks.csv"),
                List.of(
                        "session_id,status,session_time,acked,attempts,latency_ms",
                        "ok,2,30,1,1,1",
                        "behind,3,30,1,1,1",
                        "not-stopped,2,30,1,1,1",
                        "differs,3,30,1,1,1",
                        "missing,3,30,1,1,1"));
    }

    @Test
    void findsMissingBehindUnstoppedAndDifferentSessionsInAnyStore() throws Exception {
        Map<UUID, ExportedSessions.Stored> stored = Map.of(
                key("ok"), new ExportedSessions.Stored(true, 30),
                key("behind"), new ExportedSessions.Stored(false, 10),
                key("not-stopped"), new ExportedSessions.Stored(false, 30),
                key("differs"), new ExportedSessions.Stored(false, 40));
        ExportedSessions exported = new ExportedSessions() {
            @Override
            public Stored session(UUID sessionKey) {
                return stored.get(sessionKey);
            }

            @Override
            public void close() {}
        };
        AckVerifier.SessionLookup cluster = (hi, lo) -> new AdminClient.Session(
                new UUID(hi, lo).equals(key("ok")) ? SessionStatus.STOPPED : SessionStatus.ACTIVE, NAS, 3, 30, 0, 0, 0);
        AckVerifier.Report report =
                ExportVerifier.verify(acks(dir), NAS, false, exported, "kafka sink s", "kafka sink s", null);
        assertThat(report.sessions()).isEqualTo(5);
        assertThat(report.lost())
                .containsExactlyInAnyOrder(
                        "missing: not in kafka sink s",
                        "behind: session_seconds 10 < acknowledged 30",
                        "not-stopped: acknowledged Stop, kafka sink s has an active session");
        assertThat(ExportVerifier.verify(acks(dir), NAS, false, exported, "w", "the store", cluster)
                        .lost())
                .contains("differs: the store (active, 40 s) differs from the cluster (ACTIVE, 30 s)");
    }

    /** A sink type on the test class path that cannot be read back (META-INF/services in the test resources). */
    public static final class NoReadBackProvider implements io.radiusward.export.SinkProvider {
        @Override
        public String type() {
            return "no-read-back";
        }

        @Override
        public io.radiusward.export.AccountingSink create() {
            return io.radiusward.export.AccountingSink.of(batch -> {});
        }
    }

    private int run(String... args) {
        return AdminMain.run(args, new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8), errors);
    }

    private final ByteArrayOutputStream err = new ByteArrayOutputStream();
    private final PrintStream errors = new PrintStream(err, true, StandardCharsets.UTF_8);

    @Test
    void theCommandLineNeedsADatabaseOrASinkOfTheMembersConfiguration() throws Exception {
        String acks = acks(dir).toString();
        assertThat(run("verify-export", "--ack-log", acks, "--nas-id", "7")).isEqualTo(AdminMain.EXIT_USAGE);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("--config is required");

        Path config = Files.writeString(
                dir.resolve("cluster.properties"), "export.sinks=archive\nsink.archive.type=no-read-back\n");
        err.reset();
        assertThat(run(
                        "verify-export",
                        "--config",
                        config.toString(),
                        "--sink",
                        "other",
                        "--ack-log",
                        acks,
                        "--nas-id",
                        "7"))
                .isEqualTo(AdminMain.EXIT_FAILED);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("--sink other: not in export.sinks");

        err.reset();
        assertThat(run(
                        "verify-export",
                        "--config",
                        config.toString(),
                        "--sink",
                        "archive",
                        "--ack-log",
                        acks,
                        "--nas-id",
                        "7"))
                .isEqualTo(AdminMain.EXIT_FAILED);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("sinks of type no-read-back cannot be read back");

        Path unknown = Files.writeString(
                dir.resolve("unknown.properties"),
                "export.sinks=x\nsink.x.type=nowhere\nexport.plugins.dir=" + dir + "\n");
        err.reset();
        assertThat(run(
                        "verify-export",
                        "--config",
                        unknown.toString(),
                        "--sink",
                        "x",
                        "--ack-log",
                        acks,
                        "--nas-id",
                        "7"))
                .isEqualTo(AdminMain.EXIT_FAILED);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("unknown sink type \"nowhere\"");
    }
}

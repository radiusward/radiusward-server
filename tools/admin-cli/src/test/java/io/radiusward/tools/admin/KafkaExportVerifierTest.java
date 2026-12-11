/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.admin;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.export.AccountingSink;
import io.radiusward.export.Attributes;
import io.radiusward.export.Batch;
import io.radiusward.export.SessionSnapshot;
import io.radiusward.export.SinkContext;
import io.radiusward.export.SinkProvider;
import io.radiusward.exporter.Exporter;
import io.radiusward.radius.dictionary.DictionaryLoader;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.kafka.KafkaContainer;

/**
 * {@code verify-export --config <members' file> --sink <name>} against a real Kafka (ADR 0069): the sessions the Kafka
 * sink wrote, read back through its provider as a consumer must, newest version per session.
 */
class KafkaExportVerifierTest {

    private static final int NAS = 7;
    private static KafkaContainer kafka;

    @TempDir
    Path dir;

    @BeforeAll
    static void start() {
        DockerRequirement.check(
                DockerClientFactory.instance().isDockerAvailable(), Boolean.getBoolean("radiusward.require.docker"));
        kafka = new KafkaContainer("apache/kafka:4.4.0");
        kafka.start();
    }

    @AfterAll
    static void stop() {
        if (kafka != null) {
            kafka.stop();
        }
    }

    private static SessionSnapshot row(String id, long version, SessionSnapshot.State state, long seconds) {
        return new SessionSnapshot(
                SinkExportVerifierTest.key(id),
                version,
                NAS,
                id,
                state,
                SessionSnapshot.CloseCause.NONE,
                3,
                seconds,
                seconds,
                seconds,
                System.currentTimeMillis(),
                null,
                null,
                null);
    }

    @Test
    void verifiesTheSessionsTheKafkaSinkWrote() throws Exception {
        Map<String, String> settings = Map.of(
                "bootstrap.servers", kafka.getBootstrapServers(),
                "create.topics", "true",
                "partitions", "3",
                "replication.factor", "1");
        SinkProvider provider = Exporter.providers(null).get("kafka");
        assertThat(provider).as("the Kafka sink on the test class path").isNotNull();
        try (AccountingSink sink = provider.create()) {
            sink.open(new SinkContext("stream", 0, settings, new Attributes(DictionaryLoader.loadBundled())));
            sink.write(new Batch(
                    "stream",
                    1,
                    0,
                    100,
                    0,
                    List.of(),
                    List.of(
                            row("ok", 10, SessionSnapshot.State.STOPPED, 30),
                            row("behind", 20, SessionSnapshot.State.ACTIVE, 10),
                            row("not-stopped", 30, SessionSnapshot.State.ACTIVE, 30),
                            row("differs", 40, SessionSnapshot.State.ACTIVE, 40))));
            // a resync's replay: an older version of "ok" after the newer one; the newest must still count
            sink.write(new Batch(
                    "stream", 2, 0, 50, 0, List.of(), List.of(row("ok", 5, SessionSnapshot.State.ACTIVE, 0))));
        }

        StringBuilder config = new StringBuilder("export.sinks=stream\nsink.stream.type=kafka\n");
        settings.forEach((k, v) ->
                config.append("sink.stream.").append(k).append('=').append(v).append('\n'));
        Path members = Files.writeString(dir.resolve("cluster.properties"), config);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int exit = AdminMain.run(
                new String[] {
                    "verify-export",
                    "--config",
                    members.toString(),
                    "--sink",
                    "stream",
                    "--ack-log",
                    SinkExportVerifierTest.acks(dir).toString(),
                    "--nas-id",
                    Integer.toString(NAS)
                },
                new PrintStream(out, true, StandardCharsets.UTF_8),
                System.err);
        assertThat(exit).isEqualTo(AdminMain.EXIT_FAILED);
        assertThat(out.toString(StandardCharsets.UTF_8))
                .contains("lost missing: not in kafka sink stream")
                .contains("lost behind: session_seconds 10 < acknowledged 30")
                .contains("lost not-stopped: acknowledged Stop, kafka sink stream has an active session")
                .doesNotContain("lost ok")
                .contains("sessions=5")
                .contains("lost=3");
    }

    /** TACACS+ records (ADR 0070) the Kafka sink wrote, read back through its plug-in; no sessions topic needed. */
    @Test
    void verifiesTheTacacsRecordsTheKafkaSinkWrote() throws Exception {
        Map<String, String> settings = Map.of(
                "bootstrap.servers", kafka.getBootstrapServers(),
                "create.topics", "true",
                "topic.sessions", "audit.sessions",
                "topic.tacacs", "audit.tacacs",
                "topic.checkpoints", "audit.checkpoints",
                "transactions", "false");
        SinkProvider provider = Exporter.providers(null).get("kafka");
        try (AccountingSink sink = provider.create()) {
            sink.open(new SinkContext("audit", 0, settings, new Attributes(DictionaryLoader.loadBundled())));
            List<io.radiusward.export.TacacsRecord> records = TacacsExportVerifierTest.records();
            sink.write(new Batch("audit", 1, 0, 1000, 0, List.of(), List.of(), records));
            // a replay after a crash without transactions: the same records again, counted once by their event id
            sink.write(new Batch("audit", 2, 0, 1000, 0, List.of(), List.of(), records));
        }
        StringBuilder config = new StringBuilder("export.sinks=audit\nsink.audit.type=kafka\n");
        settings.forEach((k, v) ->
                config.append("sink.audit.").append(k).append('=').append(v).append('\n'));
        Path members = Files.writeString(dir.resolve("audit.properties"), config);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int exit = AdminMain.run(
                new String[] {
                    "verify-export",
                    "--config",
                    members.toString(),
                    "--sink",
                    "audit",
                    "--tacacs-ack-log",
                    TacacsExportVerifierTest.acks(dir).toString(),
                    "--nas-id",
                    Integer.toString(TacacsExportVerifierTest.DEVICE)
                },
                new PrintStream(out, true, StandardCharsets.UTF_8),
                System.err);
        assertThat(exit).isEqualTo(AdminMain.EXIT_FAILED);
        TacacsExportVerifierTest.assertOutput(out.toString(StandardCharsets.UTF_8), "kafka sink audit");
    }
}

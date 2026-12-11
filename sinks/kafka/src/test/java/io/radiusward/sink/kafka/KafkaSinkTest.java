/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.kafka;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.export.AccountingSink;
import io.radiusward.export.AccountingSinkContract;
import io.radiusward.export.Attributes;
import io.radiusward.export.Batch;
import io.radiusward.export.ExportEvent;
import io.radiusward.export.ExportJson;
import io.radiusward.export.ExportedSessions;
import io.radiusward.export.FencedException;
import io.radiusward.export.SessionSnapshot;
import io.radiusward.export.SinkContext;
import io.radiusward.radius.dictionary.DictionaryLoader;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.AdminClientConfig;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.config.ConfigResource;
import org.apache.kafka.common.config.TopicConfig;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.kafka.KafkaContainer;

/** Against a real broker (the official {@code apache/kafka} image, KRaft), as the sink guide asks of every sink. */
class KafkaSinkTest extends AccountingSinkContract {

    private static final Attributes ATTRIBUTES = new Attributes(DictionaryLoader.loadBundled());
    private static final AtomicInteger RUNS = new AtomicInteger();
    private static final byte[] ALICE = {1, 7, 'a', 'l', 'i', 'c', 'e', 8, 6, 100, 64, 0, 10};
    private static final UUID SESSION = new UUID(1, 1);
    private static KafkaContainer kafka;

    private String name;
    private String sessions;
    private String events;
    private String checkpoints;
    private String tacacs;

    @BeforeAll
    static void startKafka() {
        DockerRequirement.check(
                DockerClientFactory.instance().isDockerAvailable(), Boolean.getBoolean("radiusward.require.docker"));
        kafka = new KafkaContainer("apache/kafka:4.4.0");
        kafka.start();
    }

    @AfterAll
    static void stopKafka() {
        if (kafka != null) {
            kafka.stop();
        }
    }

    /** Topics of their own for every test, created as an operator would: data compacted or kept, one checkpoint partition. */
    @BeforeEach
    void freshTopics() throws Exception {
        int run = RUNS.incrementAndGet();
        name = "k" + run;
        sessions = name + ".sessions";
        events = name + ".events";
        checkpoints = name + ".checkpoints";
        tacacs = name + ".tacacs";
        try (Admin admin =
                Admin.create(Map.of(AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, kafka.getBootstrapServers()))) {
            admin.createTopics(List.of(
                            new NewTopic(sessions, 3, (short) 1)
                                    .configs(Map.of(
                                            TopicConfig.CLEANUP_POLICY_CONFIG, TopicConfig.CLEANUP_POLICY_COMPACT)),
                            new NewTopic(events, 3, (short) 1),
                            new NewTopic(tacacs, 3, (short) 1),
                            new NewTopic(checkpoints, 1, (short) 1)
                                    .configs(Map.of(
                                            TopicConfig.CLEANUP_POLICY_CONFIG, TopicConfig.CLEANUP_POLICY_COMPACT))))
                    .all()
                    .get();
        }
    }

    private Map<String, String> settings(String mode) {
        Map<String, String> s = new HashMap<>();
        s.put("bootstrap.servers", kafka.getBootstrapServers());
        s.put("mode", mode);
        s.put("topic.sessions", sessions);
        s.put("topic.events", events);
        s.put("topic.checkpoints", checkpoints);
        s.put("topic.tacacs", tacacs);
        return s;
    }

    private KafkaSink open(Map<String, String> settings) throws Exception {
        KafkaSink sink = new KafkaSink();
        sink.open(new SinkContext(name, 0, settings, ATTRIBUTES));
        return sink;
    }

    @Override
    protected AccountingSink openSink() throws Exception {
        return open("sessions+events");
    }

    private KafkaSink open(String mode) throws Exception {
        return open(settings(mode));
    }

    private static ExportEvent event(long position, UUID sessionKey) {
        return new ExportEvent(
                new UUID(9, position),
                position,
                1_767_225_600_000L + position,
                3,
                1,
                sessionKey,
                sessionKey == null ? null : "s-1",
                sessionKey == null ? 7 : 3,
                ExportEvent.EventOutcome.APPLIED,
                sessionKey == null ? null : 60L,
                null,
                position,
                2 * position,
                sessionKey == null ? null : ALICE);
    }

    private static SessionSnapshot session(long version) {
        return new SessionSnapshot(
                SESSION,
                version,
                3,
                "s-1",
                SessionSnapshot.State.ACTIVE,
                SessionSnapshot.CloseCause.NONE,
                3,
                60L,
                version,
                2 * version,
                1_767_225_600_000L + version,
                1_767_225_000_000L,
                null,
                ALICE);
    }

    private static Batch batch(long epoch, long from, long to) {
        return new Batch("k", epoch, from, to, 0, List.of(event(to, SESSION)), List.of(session(to)));
    }

    /** Every committed record of a topic, read as a consumer must: read_committed. */
    private static List<ConsumerRecord<String, String>> committed(String topic) {
        Properties p = new Properties();
        p.put(ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, kafka.getBootstrapServers());
        p.put(ConsumerConfig.ISOLATION_LEVEL_CONFIG, "read_committed");
        p.put(ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName());
        p.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName());
        List<ConsumerRecord<String, String>> out = new ArrayList<>();
        try (KafkaConsumer<String, String> c = new KafkaConsumer<>(p)) {
            List<TopicPartition> parts = c.partitionsFor(topic).stream()
                    .map(i -> new TopicPartition(topic, i.partition()))
                    .toList();
            c.assign(parts);
            c.seekToBeginning(parts);
            Map<TopicPartition, Long> end = c.endOffsets(parts);
            long deadline = System.nanoTime() + 30_000_000_000L;
            while (parts.stream().anyMatch(tp -> c.position(tp) < end.get(tp))) {
                assertThat(System.nanoTime())
                        .as("read " + topic + " to its end")
                        .isLessThan(deadline);
                c.poll(Duration.ofMillis(200)).forEach(out::add);
            }
        }
        out.sort((a, b) -> Long.compare(version(a), version(b)));
        return out;
    }

    private static long version(ConsumerRecord<String, String> r) {
        var h = r.headers().lastHeader(KafkaSink.VERSION_HEADER);
        return h == null ? r.offset() : Long.parseLong(new String(h.value(), StandardCharsets.US_ASCII));
    }

    private static String header(ConsumerRecord<String, String> r, String key) {
        return new String(r.headers().lastHeader(key).value(), StandardCharsets.US_ASCII);
    }

    @Test
    void writesSessionsEventsAndTheCheckpointAndResumesThere() throws Exception {
        KafkaSink sink = open("sessions+events");
        assertThat(sink.checkpointStyle()).isEqualTo(KafkaSink.CheckpointStyle.TRANSACTIONAL);
        assertThat(sink.storedPosition()).isEqualTo(-1);
        ExportEvent nasWide = event(150, null);
        sink.write(new Batch("k", 1, 0, 100, 0, List.of(event(100, SESSION)), List.of(session(100))));
        sink.write(new Batch("k", 1, 100, 200, 0, List.of(nasWide, event(200, SESSION)), List.of(session(200))));
        sink.close();

        List<ConsumerRecord<String, String>> s = committed(sessions);
        assertThat(s).hasSize(2);
        assertThat(s.get(1).key()).isEqualTo(SESSION.toString());
        assertThat(s.get(1).value()).isEqualTo(ExportJson.session(session(200), ATTRIBUTES));
        assertThat(header(s.get(1), KafkaSink.TYPE_HEADER)).isEqualTo("session");
        assertThat(header(s.get(1), KafkaSink.VERSION_HEADER)).isEqualTo("200");

        List<ConsumerRecord<String, String>> e = committed(events);
        assertThat(e).extracting(ConsumerRecord::key).containsExactly(SESSION.toString(), "nas:3", SESSION.toString());
        assertThat(e.get(1).value()).isEqualTo(ExportJson.event(nasWide, ATTRIBUTES));
        assertThat(header(e.get(1), KafkaSink.TYPE_HEADER)).isEqualTo("event");
        assertThat(header(e.get(1), KafkaSink.EVENT_ID_HEADER))
                .isEqualTo(nasWide.eventId().toString());
        assertThat(header(e.get(1), KafkaSink.VERSION_HEADER)).isEqualTo("150");
        assertThat(committed(checkpoints))
                .extracting(ConsumerRecord::key, ConsumerRecord::value)
                .last()
                .isEqualTo(org.assertj.core.groups.Tuple.tuple(name, "200 1"));

        KafkaSink again = open("sessions+events");
        assertThat(again.storedPosition()).isEqualTo(200);
        again.close();
    }

    @Test
    void sessionsModeWritesNoEvents() throws Exception {
        KafkaSink sink = open("sessions");
        sink.write(batch(1, 0, 100));
        sink.close();
        assertThat(committed(sessions)).hasSize(1);
        assertThat(committed(events)).isEmpty();
    }

    /** TACACS+ accounting records (ADR 0070): in every mode, keyed so a task's records keep their order. */
    @Test
    void tacacsRecordsGoToTheirTopicInEveryMode() throws Exception {
        io.radiusward.export.TacacsRecord stop = new io.radiusward.export.TacacsRecord(
                new java.util.UUID(0x7ac, 1),
                100,
                0,
                1001,
                1,
                io.radiusward.export.TacacsRecord.STOP,
                "alice",
                "vty0",
                "",
                15,
                6,
                1,
                1,
                List.of("task_id=7", "elapsed_time=60"));
        io.radiusward.export.TacacsRecord noTask = new io.radiusward.export.TacacsRecord(
                new java.util.UUID(0x7ac, 2),
                110,
                0,
                1001,
                1,
                io.radiusward.export.TacacsRecord.START,
                "bob",
                "",
                "",
                1,
                6,
                1,
                1,
                List.of("service=shell"));
        KafkaSink sink = open("sessions");
        Batch b = new Batch("k", 1, 0, 120, 0, List.of(), List.of(), List.of(stop, noTask));
        sink.write(b);
        sink.write(b); // the same batch again: skipped by the transaction's checkpoint
        sink.close();
        List<ConsumerRecord<String, String>> records = committed(tacacs);
        assertThat(records).extracting(ConsumerRecord::key).containsExactly("device:1001:7", "device:1001");
        assertThat(records.get(0).value()).startsWith("{\"type\":\"tacacs\",").contains("\"task_id\":\"7\"");
        assertThat(new String(
                        records.get(0)
                                .headers()
                                .lastHeader(KafkaSink.TYPE_HEADER)
                                .value(),
                        java.nio.charset.StandardCharsets.US_ASCII))
                .isEqualTo("tacacs");
        assertThat(new String(
                        records.get(0)
                                .headers()
                                .lastHeader(KafkaSink.EVENT_ID_HEADER)
                                .value(),
                        java.nio.charset.StandardCharsets.US_ASCII))
                .isEqualTo(new java.util.UUID(0x7ac, 1).toString());
    }

    @Test
    void theSameBatchTwiceChangesNothing() throws Exception {
        KafkaSink sink = open("sessions+events");
        sink.write(batch(1, 0, 100));
        sink.write(batch(1, 0, 100));
        sink.close();
        KafkaSink reopened = open("sessions+events");
        reopened.write(batch(1, 0, 100));
        reopened.close();
        assertThat(committed(sessions)).hasSize(1);
        assertThat(committed(events)).hasSize(1);
    }

    @Test
    void anOlderEpochAfterANewerOneIsFenced() throws Exception {
        KafkaSink sink = open("sessions");
        sink.write(batch(2, 0, 100));
        assertThatThrownBy(() -> sink.write(batch(1, 100, 200))).isInstanceOf(FencedException.class);
        sink.close();
        KafkaSink reopened = open("sessions");
        assertThatThrownBy(() -> reopened.write(batch(1, 100, 200))).isInstanceOf(FencedException.class);
        reopened.close();
        assertThat(committed(sessions)).hasSize(1);
    }

    @Test
    void aSecondExporterOfTheSinkFencesTheFirst() throws Exception {
        KafkaSink first = open("sessions");
        first.write(batch(1, 0, 100));
        KafkaSink second = open("sessions"); // the new lease owner: same transactional.id
        assertThat(second.storedPosition()).isEqualTo(100);
        assertThatThrownBy(() -> first.write(batch(1, 100, 200)))
                .isInstanceOf(FencedException.class)
                .hasMessageContaining("took over");
        assertThatThrownBy(() -> first.write(batch(3, 100, 200)))
                .as("fenced for good: the exporter has to open it anew")
                .hasMessageContaining("opened again");
        first.close();
        second.write(batch(2, 100, 200));
        second.close();
        assertThat(committed(sessions)).extracting(KafkaSinkTest::version).containsExactly(100L, 200L);
    }

    @Test
    void aBatchCutOffMidwayIsNeverSeen() throws Exception {
        KafkaSink sink = open("sessions");
        sink.write(batch(1, 0, 100));
        sink.close();
        // an exporter that dies inside a transaction: records sent, no commit
        Properties p = new Properties();
        p.put(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, kafka.getBootstrapServers());
        p.put(ProducerConfig.TRANSACTIONAL_ID_CONFIG, "radiusward-" + name);
        p.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName());
        p.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName());
        KafkaProducer<String, String> dying = new KafkaProducer<>(p);
        dying.initTransactions();
        dying.beginTransaction();
        dying.send(new ProducerRecord<>(sessions, SESSION.toString(), "half"));
        dying.send(new ProducerRecord<>(checkpoints, name, "999 1"));
        dying.flush();

        KafkaSink next = open("sessions"); // ends the open transaction
        assertThat(next.storedPosition()).isEqualTo(100);
        next.write(batch(1, 100, 200));
        next.close();
        dying.close(Duration.ZERO);
        assertThat(committed(sessions))
                .extracting(ConsumerRecord::value)
                .noneMatch("half"::equals)
                .hasSize(2);
    }

    @Test
    void aResyncWritesTheReplayedTailAgainSoTheNewestSessionIsLastAgain() throws Exception {
        KafkaSink sink = open("sessions");
        sink.write(batch(1, 0, 100));
        sink.write(batch(1, 100, 200));
        sink.close();
        KafkaSink resynced = open("sessions"); // admin resync: a newer epoch, replaying from an older position
        resynced.write(batch(2, 0, 100));
        resynced.write(batch(2, 100, 200));
        resynced.close();
        List<ConsumerRecord<String, String>> s = committed(sessions);
        assertThat(s).hasSize(4);
        ConsumerRecord<String, String> last =
                s.stream().max((a, b) -> Long.compare(a.offset(), b.offset())).orElseThrow();
        assertThat(version(last)).as("compaction keeps the newest").isEqualTo(200);
    }

    @Test
    void refusesAMissingCheckpointTopicAndMissingBrokers() {
        Map<String, String> missing = settings("sessions");
        missing.put("topic.checkpoints", name + ".nowhere");
        assertThatThrownBy(() -> open(missing))
                .hasMessageContaining("does not exist")
                .hasMessageContaining("create.topics");

        Map<String, String> noServers = settings("sessions");
        noServers.remove("bootstrap.servers");
        assertThatThrownBy(() -> open(noServers)).hasMessageContaining("bootstrap.servers is required");
    }

    @Test
    void withoutTransactionsItWritesAndKeepsNoPositionOfItsOwn() throws Exception {
        Map<String, String> plain = settings("sessions+events");
        plain.put("transactions", "false");
        plain.put("kafka.compression.type", "zstd"); // passed through: the compression library comes with the sink
        KafkaSink sink = open(plain);
        assertThat(sink.checkpointStyle()).isEqualTo(KafkaSink.CheckpointStyle.IDEMPOTENT_REPLAY);
        assertThat(sink.storedPosition()).isEqualTo(-1);
        sink.write(batch(1, 0, 100));
        sink.write(batch(1, 0, 100)); // the same batch again in this run: nothing new
        sink.write(batch(1, 100, 200));
        assertThatThrownBy(() -> sink.write(batch(0, 200, 300))).isInstanceOf(FencedException.class);
        sink.close();
        assertThat(committed(sessions)).extracting(KafkaSinkTest::version).containsExactly(100L, 200L);
        assertThat(committed(events)).hasSize(2);
        assertThat(committed(checkpoints)).as("no position of its own").isEmpty();

        KafkaSink reopened = open(plain);
        assertThat(reopened.storedPosition())
                .as("the exporter resumes from the cluster's checkpoint")
                .isEqualTo(-1);
        reopened.close();
    }

    @Test
    void createsTheMissingTopicsAsTheyMustBe() throws Exception {
        Map<String, String> s = settings("sessions+events");
        s.put("topic.sessions", name + ".new.sessions");
        s.put("topic.events", name + ".new.events");
        s.put("topic.checkpoints", name + ".new.checkpoints");
        s.put("topic.tacacs", name + ".new.tacacs");
        s.put("create.topics", "true");
        s.put("partitions", "2");
        s.put("replication.factor", "1");
        KafkaSink sink = open(s);
        sink.write(batch(1, 0, 100));
        sink.close();
        KafkaSink again = open(s); // the topics exist now: nothing to create, nothing fails
        assertThat(again.storedPosition()).isEqualTo(100);
        again.close();

        try (Admin admin =
                Admin.create(Map.of(AdminClientConfig.BOOTSTRAP_SERVERS_CONFIG, kafka.getBootstrapServers()))) {
            var described = admin.describeTopics(List.of(
                            name + ".new.sessions",
                            name + ".new.events",
                            name + ".new.checkpoints",
                            name + ".new.tacacs"))
                    .allTopicNames()
                    .get();
            assertThat(described.get(name + ".new.sessions").partitions()).hasSize(2);
            assertThat(described.get(name + ".new.events").partitions()).hasSize(2);
            assertThat(described.get(name + ".new.checkpoints").partitions()).hasSize(1);
            assertThat(described.get(name + ".new.tacacs").partitions())
                    .as("TACACS+ records, in every mode")
                    .hasSize(2);
            var configs = admin.describeConfigs(List.of(
                            new ConfigResource(ConfigResource.Type.TOPIC, name + ".new.sessions"),
                            new ConfigResource(ConfigResource.Type.TOPIC, name + ".new.events"),
                            new ConfigResource(ConfigResource.Type.TOPIC, name + ".new.checkpoints")))
                    .all()
                    .get();
            Map<String, String> policy = new HashMap<>();
            configs.forEach((r, c) -> policy.put(
                    r.name(), c.get(TopicConfig.CLEANUP_POLICY_CONFIG).value()));
            assertThat(policy)
                    .containsEntry(name + ".new.sessions", "compact")
                    .containsEntry(name + ".new.events", "delete")
                    .containsEntry(name + ".new.checkpoints", "compact");
        }
    }

    @Test
    void theProviderReadsBackTheNewestVersionOfEverySession() throws Exception {
        KafkaSink sink = open("sessions");
        sink.write(batch(1, 0, 100));
        sink.write(batch(1, 100, 200));
        sink.close();
        KafkaSink resynced = open("sessions"); // an older version written after the newer ones
        resynced.write(batch(2, 0, 100));
        resynced.close();

        try (var read =
                new KafkaSinkProvider().exportedSessions(new SinkContext(name, 0, settings("sessions"), null))) {
            var s = read.session(SESSION);
            assertThat(s).as("version 200 wins over the replayed 100").isNotNull();
            assertThat(s.sessionSeconds()).isEqualTo(60);
            assertThat(s.stopped()).isFalse();
            assertThat(read.session(new UUID(7, 7))).isNull();
        }
        Map<String, String> missing = settings("sessions");
        missing.put("topic.sessions", name + ".nowhere");
        missing.put("topic.tacacs", name + ".nowhere-tacacs");
        try (ExportedSessions nowhere =
                new KafkaSinkProvider().exportedSessions(new SinkContext(name, 0, missing, null))) {
            // each topic is read on its first question: a check of TACACS+ records needs no sessions topic
            assertThatThrownBy(() -> nowhere.session(new UUID(7, 7)))
                    .hasMessageContaining("topic " + name + ".nowhere does not exist");
            assertThatThrownBy(() -> nowhere.tacacsRecords(1001, "t-1"))
                    .hasMessageContaining("topic " + name + ".nowhere-tacacs does not exist");
        }
    }

    @Test
    void theProviderNamesTheType() {
        KafkaSinkProvider provider = new KafkaSinkProvider();
        assertThat(provider.type()).isEqualTo("kafka");
        assertThat(provider.create()).isInstanceOf(KafkaSink.class);
    }
}

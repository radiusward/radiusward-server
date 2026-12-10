/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.kafka;

import io.radiusward.export.AccountingSink;
import io.radiusward.export.Attributes;
import io.radiusward.export.Batch;
import io.radiusward.export.ExportEvent;
import io.radiusward.export.ExportJson;
import io.radiusward.export.FencedException;
import io.radiusward.export.SessionSnapshot;
import io.radiusward.export.SinkContext;
import io.radiusward.export.StorageMode;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import org.apache.kafka.clients.admin.Admin;
import org.apache.kafka.clients.admin.NewTopic;
import org.apache.kafka.clients.consumer.Consumer;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.clients.producer.RecordMetadata;
import org.apache.kafka.common.PartitionInfo;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.config.TopicConfig;
import org.apache.kafka.common.errors.InvalidProducerEpochException;
import org.apache.kafka.common.errors.ProducerFencedException;
import org.apache.kafka.common.errors.TopicExistsException;
import org.apache.kafka.common.header.internals.RecordHeaders;
import org.apache.kafka.common.serialization.ByteArraySerializer;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;

/**
 * Publishes the committed accounting to Kafka (ADR 0069): session snapshots to a compacted topic keyed by session,
 * events (mode {@code sessions+events}) to a topic keyed by session, NAS-wide events by {@code nas:<nas id>}; the values
 * are {@link ExportJson} records.
 *
 * <p>Transactional (the default): each batch and a checkpoint record ({@code <position> <epoch>}, keyed by the sink's
 * name on the checkpoint topic) are committed in one Kafka transaction, so consumers reading committed see a batch whole
 * or not at all and the checkpoint matches the data exactly. Every exporter of the sink shares one {@code
 * transactional.id}: a new owner's {@code initTransactions} fences the previous producer, whose next write fails with
 * {@link FencedException}; a batch of an older lease epoch than the checkpoint's is refused as well.
 *
 * <p>With {@code transactions = false}, for brokers without transactions, the sink keeps no position and the exporter
 * resumes from the cluster's checkpoint: after a crash or a lease handover the last batches can arrive again.
 */
public final class KafkaSink implements AccountingSink {

    static final String TYPE_HEADER = "radiusward-type";
    static final String VERSION_HEADER = "radiusward-version";
    static final String EVENT_ID_HEADER = "radiusward-event-id";

    /** {@code sink.<name>.kafka.*} keys the sink sets itself: changing them would break its guarantees. */
    static final Set<String> MANAGED = Set.of(
            ProducerConfig.BOOTSTRAP_SERVERS_CONFIG,
            ProducerConfig.ACKS_CONFIG,
            ProducerConfig.ENABLE_IDEMPOTENCE_CONFIG,
            ProducerConfig.TRANSACTIONAL_ID_CONFIG,
            ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG,
            ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG,
            ConsumerConfig.ISOLATION_LEVEL_CONFIG,
            ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG,
            ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG,
            ConsumerConfig.ENABLE_AUTO_COMMIT_CONFIG,
            ConsumerConfig.ALLOW_AUTO_CREATE_TOPICS_CONFIG);

    private static final String KAFKA = "kafka.";
    private static final long BUFFER_MEMORY = 8L << 20;
    private static final Duration CHECKPOINT_READ = Duration.ofSeconds(30);
    /** How long a topic created just before may take to show in a broker's metadata. */
    static final Duration TOPIC_APPEARS = Duration.ofSeconds(5);

    private String name;
    private Attributes attributes;
    private boolean events;
    private boolean transactions;
    private String sessionsTopic;
    private String eventsTopic;
    private String tacacsTopic;
    private String checkpointsTopic;
    private KafkaProducer<String, byte[]> producer;
    private long position = -1;
    private long epoch;

    @Override
    public void open(SinkContext context) throws InterruptedException, ExecutionException {
        name = context.name();
        attributes = context.attributes();
        events = context.mode() == StorageMode.SESSIONS_AND_EVENTS;
        transactions = context.bool("transactions", true);
        sessionsTopic = context.setting("topic.sessions", "radiusward.sessions");
        eventsTopic = context.setting("topic.events", "radiusward.events");
        tacacsTopic = context.setting("topic.tacacs", "radiusward.tacacs");
        checkpointsTopic = context.setting("topic.checkpoints", "radiusward.checkpoints");
        Properties client = clientProperties(context);
        if (context.bool("create.topics", false)) {
            createTopics(context, client);
        }
        producer = new KafkaProducer<>(producerProperties(context, client, transactions));
        if (!transactions) {
            return;
        }
        try {
            // fences every earlier producer of this transactional.id and ends its open transaction, so the
            // checkpoint read next is final
            producer.initTransactions();
            readCheckpoint(client);
        } catch (RuntimeException e) {
            close();
            throw e;
        }
    }

    /**
     * What every client of the sink shares: the brokers, a client id, and {@code sink.<name>.kafka.*} as given (TLS,
     * SASL, timeouts, compression), except the keys the sink manages.
     */
    static Properties clientProperties(SinkContext context) {
        Properties p = new Properties();
        p.put(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, context.required("bootstrap.servers"));
        p.put(ProducerConfig.CLIENT_ID_CONFIG, "radiusward-" + context.name() + "-m" + context.memberId());
        for (Map.Entry<String, String> e : context.settings().entrySet()) {
            if (!e.getKey().startsWith(KAFKA)) {
                continue;
            }
            String key = e.getKey().substring(KAFKA.length());
            if (MANAGED.contains(key)) {
                throw new IllegalArgumentException("sink." + context.name() + "." + e.getKey()
                        + " is set by the sink itself"
                        + (key.equals(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG)
                                ? "; use sink." + context.name() + ".bootstrap.servers"
                                : ""));
            }
            p.put(key, e.getValue());
        }
        return p;
    }

    /** The producer: idempotent, every replica acknowledging, transactional unless switched off; 8 MiB of buffer. */
    static Properties producerProperties(SinkContext context, Properties client, boolean transactions) {
        Properties p = new Properties();
        p.putAll(client);
        p.putIfAbsent(ProducerConfig.BUFFER_MEMORY_CONFIG, Long.toString(BUFFER_MEMORY));
        p.put(ProducerConfig.ENABLE_IDEMPOTENCE_CONFIG, "true");
        p.put(ProducerConfig.ACKS_CONFIG, "all");
        p.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName());
        p.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, ByteArraySerializer.class.getName());
        if (transactions) {
            p.put(
                    ProducerConfig.TRANSACTIONAL_ID_CONFIG,
                    context.setting("transactional.id", "radiusward-" + context.name()));
        }
        return p;
    }

    /**
     * Creates the topics the sink writes to that do not exist yet: sessions and checkpoints compacted, the checkpoint
     * topic with one partition; partitions and replication factor from the settings, or the brokers' defaults.
     */
    private void createTopics(SinkContext context, Properties client) throws InterruptedException, ExecutionException {
        Optional<Integer> partitions =
                Optional.ofNullable(context.settings().get("partitions")).map(Integer::valueOf);
        Optional<Short> replication = Optional.ofNullable(context.settings().get("replication.factor"))
                .map(Short::valueOf);
        Map<String, String> compact = Map.of(TopicConfig.CLEANUP_POLICY_CONFIG, TopicConfig.CLEANUP_POLICY_COMPACT);
        List<NewTopic> wanted = new ArrayList<>();
        wanted.add(new NewTopic(sessionsTopic, partitions, replication).configs(compact));
        if (events) {
            wanted.add(new NewTopic(eventsTopic, partitions, replication));
        }
        wanted.add(new NewTopic(tacacsTopic, partitions, replication)); // every mode (ADR 0070)
        if (transactions) {
            wanted.add(new NewTopic(checkpointsTopic, Optional.of(1), replication).configs(compact));
        }
        Properties admin = new Properties();
        admin.putAll(client);
        admin.put(ProducerConfig.CLIENT_ID_CONFIG, client.getProperty(ProducerConfig.CLIENT_ID_CONFIG) + "-admin");
        try (Admin a = Admin.create(admin)) {
            for (var result : a.createTopics(wanted).values().values()) {
                try {
                    result.get();
                } catch (ExecutionException e) {
                    if (!(e.getCause() instanceof TopicExistsException)) {
                        throw e;
                    }
                }
            }
        }
    }

    /**
     * A topic's partitions, waiting up to {@code wait} for a topic created just before: a broker learns of a new topic
     * a moment after the controller confirmed it, and until then answers that it does not exist. Empty when it still
     * does not.
     */
    static List<PartitionInfo> partitions(Consumer<?, ?> consumer, String topic, Duration wait) {
        long deadline = System.nanoTime() + wait.toNanos();
        while (true) {
            List<PartitionInfo> partitions = consumer.partitionsFor(topic, wait);
            if ((partitions != null && !partitions.isEmpty()) || System.nanoTime() - deadline >= 0) {
                return partitions == null ? List.of() : partitions;
            }
            try {
                Thread.sleep(100);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return List.of();
            }
        }
    }

    /** The last committed checkpoint record of this sink: the compacted topic holds one per sink name. */
    private void readCheckpoint(Properties client) {
        Properties p = new Properties();
        p.putAll(client);
        p.put(ConsumerConfig.CLIENT_ID_CONFIG, client.getProperty(ConsumerConfig.CLIENT_ID_CONFIG) + "-checkpoint");
        p.put(ConsumerConfig.ISOLATION_LEVEL_CONFIG, "read_committed");
        p.put(ConsumerConfig.ENABLE_AUTO_COMMIT_CONFIG, "false");
        p.put(ConsumerConfig.ALLOW_AUTO_CREATE_TOPICS_CONFIG, "false");
        p.put(ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName());
        p.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName());
        try (KafkaConsumer<String, String> consumer = new KafkaConsumer<>(p)) {
            List<PartitionInfo> partitions = partitions(consumer, checkpointsTopic, TOPIC_APPEARS);
            if (partitions == null || partitions.isEmpty()) {
                throw new IllegalStateException("sink " + name + ": topic " + checkpointsTopic
                        + " does not exist; create it compacted with one partition, or set create.topics = true");
            }
            if (partitions.size() != 1) {
                throw new IllegalStateException(
                        "sink " + name + ": topic " + checkpointsTopic + " must have one partition");
            }
            TopicPartition tp = new TopicPartition(checkpointsTopic, 0);
            consumer.assign(List.of(tp));
            consumer.seekToBeginning(List.of(tp));
            long end = consumer.endOffsets(List.of(tp), CHECKPOINT_READ).get(tp);
            long deadline = System.nanoTime() + CHECKPOINT_READ.toNanos();
            while (consumer.position(tp, CHECKPOINT_READ) < end) {
                if (System.nanoTime() > deadline) {
                    throw new IllegalStateException(
                            "sink " + name + ": could not read " + checkpointsTopic + " to its end");
                }
                for (ConsumerRecord<String, String> r : consumer.poll(Duration.ofMillis(500))) {
                    if (name.equals(r.key()) && r.value() != null) {
                        String[] f = r.value().trim().split(" ");
                        position = Long.parseLong(f[0]);
                        epoch = Long.parseLong(f[1]);
                    }
                }
            }
        }
    }

    @Override
    public CheckpointStyle checkpointStyle() {
        return transactions ? CheckpointStyle.TRANSACTIONAL : CheckpointStyle.IDEMPOTENT_REPLAY;
    }

    @Override
    public long storedPosition() {
        return transactions ? position : -1;
    }

    @Override
    public void write(Batch batch) throws FencedException, InterruptedException {
        if (batch.epoch() < epoch) {
            throw new FencedException("epoch " + batch.epoch() + " < stored epoch " + epoch);
        }
        if (batch.epoch() == epoch && batch.toPosition() <= position) {
            return; // written already: the same batch again changes nothing (a resync comes with a newer epoch)
        }
        if (producer == null) {
            throw new IllegalStateException("sink " + name + " was fenced; it has to be opened again");
        }
        if (transactions) {
            writeInTransaction(batch);
        } else {
            writeAndWait(batch);
        }
        position = batch.toPosition();
        epoch = batch.epoch();
    }

    private void writeInTransaction(Batch batch) throws FencedException {
        try {
            producer.beginTransaction();
            send(batch);
            producer.send(
                    new ProducerRecord<>(checkpointsTopic, name, ascii(batch.toPosition() + " " + batch.epoch())));
            producer.commitTransaction();
        } catch (ProducerFencedException | InvalidProducerEpochException e) {
            // a newer producer of this transactional.id exists (Kafka 4 reports it as an old epoch): this one is done;
            // should this member own the sink again, the next write fails and the exporter opens it anew
            close();
            throw new FencedException("another exporter of sink " + name + " took over: " + e.getMessage());
        } catch (RuntimeException e) {
            abortQuietly();
            throw e;
        }
    }

    /** Without transactions: durable when the brokers have acknowledged every record of the batch. */
    private void writeAndWait(Batch batch) throws InterruptedException {
        List<Future<RecordMetadata>> sent = send(batch);
        producer.flush();
        for (Future<RecordMetadata> f : sent) {
            try {
                f.get();
            } catch (ExecutionException e) {
                throw e.getCause() instanceof RuntimeException r
                        ? r
                        : new IllegalStateException("sink " + name + ": a record was not written", e.getCause());
            }
        }
    }

    private List<Future<RecordMetadata>> send(Batch batch) {
        List<Future<RecordMetadata>> sent = new ArrayList<>(
                batch.events().size() + batch.sessions().size() + batch.tacacs().size());
        if (events) {
            for (ExportEvent e : batch.events()) {
                String key = e.sessionKey() == null
                        ? "nas:" + e.nasId()
                        : e.sessionKey().toString();
                RecordHeaders h = headers("event", e.logPosition());
                h.add(EVENT_ID_HEADER, ascii(e.eventId().toString()));
                sent.add(producer.send(new ProducerRecord<>(eventsTopic, null, key, record(e), h)));
            }
        }
        for (io.radiusward.export.TacacsRecord r : batch.tacacs()) { // every mode: the TACACS+ audit trail
            String task = r.argument("task_id");
            // a task's records keep their order on one partition; without a task_id, the device's do
            String key = task == null ? "device:" + r.deviceId() : "device:" + r.deviceId() + ":" + task;
            RecordHeaders h = headers("tacacs", r.logPosition());
            h.add(EVENT_ID_HEADER, ascii(r.eventId().toString()));
            sent.add(producer.send(new ProducerRecord<>(tacacsTopic, null, key, record(r), h)));
        }
        for (SessionSnapshot s : batch.sessions()) {
            sent.add(producer.send(new ProducerRecord<>(
                    sessionsTopic,
                    null,
                    s.sessionKey().toString(),
                    record(s),
                    headers("session", s.projectionVersion()))));
        }
        return sent;
    }

    private static RecordHeaders headers(String type, long version) {
        RecordHeaders h = new RecordHeaders();
        h.add(TYPE_HEADER, ascii(type));
        h.add(VERSION_HEADER, ascii(Long.toString(version)));
        return h;
    }

    private void abortQuietly() {
        try {
            producer.abortTransaction();
        } catch (RuntimeException ignored) {
            // the exporter closes the sink after a failed write and opens it again, which ends the transaction too
        }
    }

    /** An event's record value: written as bytes into the reused buffer, then the array the producer keeps. */
    private byte[] record(ExportEvent e) {
        ExportJson.event(recordBytes.reset(), e, attributes);
        return recordBytes.toByteArray();
    }

    private byte[] record(io.radiusward.export.TacacsRecord r) {
        ExportJson.tacacs(recordBytes.reset(), r);
        return recordBytes.toByteArray();
    }

    private byte[] record(SessionSnapshot s) {
        ExportJson.session(recordBytes.reset(), s, attributes);
        return recordBytes.toByteArray();
    }

    /** One record at a time (ADR 0071 X4): no string per record, one copy into the value array. */
    private final io.radiusward.export.JsonBytes recordBytes = new io.radiusward.export.JsonBytes();

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    @Override
    public void close() {
        if (producer != null) {
            producer.close(Duration.ofSeconds(5));
            producer = null;
        }
    }
}

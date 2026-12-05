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
import java.util.List;
import java.util.Properties;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.clients.producer.KafkaProducer;
import org.apache.kafka.clients.producer.ProducerConfig;
import org.apache.kafka.clients.producer.ProducerRecord;
import org.apache.kafka.common.PartitionInfo;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.errors.InvalidProducerEpochException;
import org.apache.kafka.common.errors.ProducerFencedException;
import org.apache.kafka.common.header.internals.RecordHeaders;
import org.apache.kafka.common.serialization.ByteArraySerializer;
import org.apache.kafka.common.serialization.StringDeserializer;
import org.apache.kafka.common.serialization.StringSerializer;

/**
 * Publishes the committed accounting to Kafka (ADR 0069): session snapshots to a compacted topic keyed by session,
 * events (mode {@code sessions+events}) to a topic keyed by session, NAS-wide events by {@code nas:<nas id>}; the values
 * are {@link ExportJson} records.
 *
 * <p>Transactional: each batch and a checkpoint record ({@code <position> <epoch>}, keyed by the sink's name on the
 * checkpoint topic) are committed in one Kafka transaction, so consumers reading committed see a batch whole or not at
 * all and the checkpoint matches the data exactly. Every exporter of the sink shares one {@code transactional.id}: a new
 * owner's {@code initTransactions} fences the previous producer, whose next write fails with {@link FencedException};
 * a batch of an older lease epoch than the checkpoint's is refused as well.
 */
public final class KafkaSink implements AccountingSink {

    static final String TYPE_HEADER = "radiusward-type";
    static final String VERSION_HEADER = "radiusward-version";
    static final String EVENT_ID_HEADER = "radiusward-event-id";

    private static final long BUFFER_MEMORY = 8L << 20;
    private static final Duration CHECKPOINT_READ = Duration.ofSeconds(30);

    private String name;
    private Attributes attributes;
    private boolean events;
    private String sessionsTopic;
    private String eventsTopic;
    private String checkpointsTopic;
    private KafkaProducer<String, byte[]> producer;
    private long position = -1;
    private long epoch;

    @Override
    public void open(SinkContext context) {
        name = context.name();
        attributes = context.attributes();
        events = context.mode() == StorageMode.SESSIONS_AND_EVENTS;
        sessionsTopic = context.setting("topic.sessions", "radiusward.sessions");
        eventsTopic = context.setting("topic.events", "radiusward.events");
        checkpointsTopic = context.setting("topic.checkpoints", "radiusward.checkpoints");
        if (!Boolean.parseBoolean(context.setting("transactions", "true"))) {
            throw new IllegalArgumentException("sink." + name + ".transactions = false is not supported yet");
        }
        String servers = context.required("bootstrap.servers");
        String clientId = "radiusward-" + name + "-m" + context.memberId();

        Properties p = new Properties();
        p.put(ProducerConfig.BOOTSTRAP_SERVERS_CONFIG, servers);
        p.put(ProducerConfig.CLIENT_ID_CONFIG, clientId);
        p.put(ProducerConfig.TRANSACTIONAL_ID_CONFIG, context.setting("transactional.id", "radiusward-" + name));
        p.put(ProducerConfig.ENABLE_IDEMPOTENCE_CONFIG, "true");
        p.put(ProducerConfig.ACKS_CONFIG, "all");
        p.put(ProducerConfig.BUFFER_MEMORY_CONFIG, Long.toString(BUFFER_MEMORY));
        p.put(ProducerConfig.KEY_SERIALIZER_CLASS_CONFIG, StringSerializer.class.getName());
        p.put(ProducerConfig.VALUE_SERIALIZER_CLASS_CONFIG, ByteArraySerializer.class.getName());
        producer = new KafkaProducer<>(p);
        try {
            // fences every earlier producer of this transactional.id and ends its open transaction, so the
            // checkpoint read next is final
            producer.initTransactions();
            readCheckpoint(servers, clientId);
        } catch (RuntimeException e) {
            close();
            throw e;
        }
    }

    /** The last committed checkpoint record of this sink: the compacted topic holds one per sink name. */
    private void readCheckpoint(String servers, String clientId) {
        Properties p = new Properties();
        p.put(ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, servers);
        p.put(ConsumerConfig.CLIENT_ID_CONFIG, clientId + "-checkpoint");
        p.put(ConsumerConfig.ISOLATION_LEVEL_CONFIG, "read_committed");
        p.put(ConsumerConfig.ENABLE_AUTO_COMMIT_CONFIG, "false");
        p.put(ConsumerConfig.ALLOW_AUTO_CREATE_TOPICS_CONFIG, "false");
        p.put(ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName());
        p.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName());
        try (KafkaConsumer<String, String> consumer = new KafkaConsumer<>(p)) {
            List<PartitionInfo> partitions = consumer.partitionsFor(checkpointsTopic, CHECKPOINT_READ);
            if (partitions == null || partitions.isEmpty()) {
                throw new IllegalStateException("sink " + name + ": topic " + checkpointsTopic
                        + " does not exist; create it compacted with one partition");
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
        return CheckpointStyle.TRANSACTIONAL;
    }

    @Override
    public long storedPosition() {
        return position;
    }

    @Override
    public void write(Batch batch) throws FencedException {
        if (batch.epoch() < epoch) {
            throw new FencedException("epoch " + batch.epoch() + " < stored epoch " + epoch);
        }
        if (batch.epoch() == epoch && batch.toPosition() <= position) {
            return; // committed already: the same batch again changes nothing (a resync comes with a newer epoch)
        }
        if (producer == null) {
            throw new IllegalStateException("sink " + name + " was fenced; it has to be opened again");
        }
        try {
            producer.beginTransaction();
            if (events) {
                for (ExportEvent e : batch.events()) {
                    String key = e.sessionKey() == null
                            ? "nas:" + e.nasId()
                            : e.sessionKey().toString();
                    RecordHeaders h = headers("event", e.logPosition());
                    h.add(EVENT_ID_HEADER, ascii(e.eventId().toString()));
                    producer.send(
                            new ProducerRecord<>(eventsTopic, null, key, utf8(ExportJson.event(e, attributes)), h));
                }
            }
            for (SessionSnapshot s : batch.sessions()) {
                producer.send(new ProducerRecord<>(
                        sessionsTopic,
                        null,
                        s.sessionKey().toString(),
                        utf8(ExportJson.session(s, attributes)),
                        headers("session", s.projectionVersion())));
            }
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
        position = batch.toPosition();
        epoch = batch.epoch();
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

    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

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

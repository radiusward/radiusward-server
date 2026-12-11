/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.kafka;

import io.radiusward.export.ExportedSessions;
import io.radiusward.export.SinkContext;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.kafka.clients.consumer.ConsumerConfig;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.apache.kafka.clients.consumer.KafkaConsumer;
import org.apache.kafka.common.TopicPartition;
import org.apache.kafka.common.header.Header;
import org.apache.kafka.common.serialization.StringDeserializer;

/**
 * The topics read back as a consumer must (ADR 0069): read committed, to their end. Sessions keep the newest version of
 * every session; TACACS+ records (ADR 0070) count once per event id. Each topic is read on its first question, so a
 * check of one kind needs only its own topic. The records are the sink's own {@code ExportJson}, so the few fields
 * needed are taken by name.
 */
final class KafkaExportedSessions implements ExportedSessions {

    private static final Pattern STATE = Pattern.compile("\"state\":\"([a-z]+)\"");
    private static final Pattern SECONDS = Pattern.compile("\"session_seconds\":(\\d+)");
    private static final Duration TIMEOUT = Duration.ofSeconds(60);

    private record Newest(long version, Stored stored) {}

    private record Tacacs(long position, String type) {}

    private final SinkContext context;
    private Map<UUID, Newest> sessions;
    private Map<String, Map<String, Tacacs>> tacacs; // "device:<id>:<task_id>" → event id → record

    KafkaExportedSessions(SinkContext context) {
        this.context = context;
    }

    /** Every committed record of {@code topic}, from its beginning to its end as it was when asked. */
    private void read(String topic, java.util.function.Consumer<ConsumerRecord<String, String>> each) {
        Properties p = new Properties();
        p.putAll(KafkaSink.clientProperties(context));
        p.put(ConsumerConfig.CLIENT_ID_CONFIG, p.getProperty(ConsumerConfig.CLIENT_ID_CONFIG) + "-verify");
        p.put(ConsumerConfig.ISOLATION_LEVEL_CONFIG, "read_committed");
        p.put(ConsumerConfig.ENABLE_AUTO_COMMIT_CONFIG, "false");
        p.put(ConsumerConfig.ALLOW_AUTO_CREATE_TOPICS_CONFIG, "false");
        p.put(ConsumerConfig.KEY_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName());
        p.put(ConsumerConfig.VALUE_DESERIALIZER_CLASS_CONFIG, StringDeserializer.class.getName());
        try (KafkaConsumer<String, String> consumer = new KafkaConsumer<>(p)) {
            var info = KafkaSink.partitions(consumer, topic, KafkaSink.TOPIC_APPEARS);
            if (info == null || info.isEmpty()) {
                throw new IllegalStateException("topic " + topic + " does not exist");
            }
            List<TopicPartition> parts = info.stream()
                    .map(i -> new TopicPartition(topic, i.partition()))
                    .toList();
            consumer.assign(parts);
            consumer.seekToBeginning(parts);
            Map<TopicPartition, Long> end = consumer.endOffsets(parts, TIMEOUT);
            long deadline = System.nanoTime() + TIMEOUT.toNanos();
            while (parts.stream().anyMatch(tp -> consumer.position(tp, TIMEOUT) < end.get(tp))) {
                if (System.nanoTime() > deadline) {
                    throw new IllegalStateException("could not read " + topic + " to its end");
                }
                for (ConsumerRecord<String, String> r : consumer.poll(Duration.ofMillis(500))) {
                    each.accept(r);
                }
            }
        }
    }

    private static long version(ConsumerRecord<String, String> r) {
        Header h = r.headers().lastHeader(KafkaSink.VERSION_HEADER);
        return h == null ? -1 : Long.parseLong(new String(h.value(), StandardCharsets.US_ASCII));
    }

    private void addSession(ConsumerRecord<String, String> r) {
        long version = version(r);
        if (r.key() == null || r.value() == null || version < 0) {
            return;
        }
        UUID key = UUID.fromString(r.key());
        Newest held = sessions.get(key);
        if (held != null && held.version() >= version) {
            return; // the consumers' rule: keep the newest
        }
        Matcher state = STATE.matcher(r.value());
        Matcher seconds = SECONDS.matcher(r.value());
        boolean stopped = state.find() && state.group(1).equals("stopped");
        long s = seconds.find() ? Long.parseLong(seconds.group(1)) : 0;
        sessions.put(key, new Newest(version, new Stored(stopped, s)));
    }

    private void addTacacs(ConsumerRecord<String, String> r) {
        Header id = r.headers().lastHeader(KafkaSink.EVENT_ID_HEADER);
        if (r.key() == null || r.value() == null || id == null) {
            return;
        }
        String marker = "\"record\":\"";
        int at = r.value().indexOf(marker);
        if (at < 0) {
            return;
        }
        at += marker.length();
        String type = r.value().substring(at, r.value().indexOf('"', at));
        tacacs.computeIfAbsent(r.key(), k -> new HashMap<>())
                .putIfAbsent(new String(id.value(), StandardCharsets.US_ASCII), new Tacacs(version(r), type));
    }

    @Override
    public Stored session(UUID sessionKey) {
        if (sessions == null) {
            sessions = new HashMap<>();
            read(context.setting("topic.sessions", "radiusward.sessions"), this::addSession);
        }
        Newest n = sessions.get(sessionKey);
        return n == null ? null : n.stored();
    }

    /** The tacacs topic's records keyed {@code device:<id>:<task_id>}, as the sink keys them. */
    @Override
    public List<String> tacacsRecords(int deviceId, String taskId) {
        if (tacacs == null) {
            tacacs = new HashMap<>();
            read(context.setting("topic.tacacs", "radiusward.tacacs"), this::addTacacs);
        }
        return tacacs.getOrDefault("device:" + deviceId + ":" + taskId, Map.of()).values().stream()
                .sorted(java.util.Comparator.comparingLong(Tacacs::position))
                .map(Tacacs::type)
                .toList();
    }

    @Override
    public void close() {
        sessions = null;
        tacacs = null;
    }
}

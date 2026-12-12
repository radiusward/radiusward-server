# radiusward-sink-kafka

A sink plug-in that publishes the committed accounting to Apache Kafka, or a service that speaks its protocol: the
snapshot of a session after every change, and optionally every event, as the JSON records the file sink writes. It is
the hub when several systems need the data: export once, consume many times. `radiusward-sink-kafka` is enabled with
`sink.<name>.type = kafka`; operators set it up in a cluster's settings, no code needed. Design:
[ADR 0069](../../docs/adr/0069-kafka-sink.md); for operators and consumers: [the sink's page](../../docs/sinks/kafka.md).

**Stability:** Internal: shipped as a plug-in outside the image, `radiusward-sink-kafka-<version>-plugin.zip` on every
release ([ADR 0069](../../docs/adr/0069-kafka-sink.md), [installing](../../docs/sinks/kafka.md#installing)); it may
change in any release.

## What's inside

| Type | Role |
|---|---|
| `KafkaSinkProvider` | the `SinkProvider` for `type = kafka`, registered in `META-INF/services` |
| `src/assembly/plugin.xml` | the plug-in zip: the sink and the libraries the member lacks, checked by `PluginZipIT` |
| `KafkaSink` | one Kafka transaction per batch: the records and a checkpoint record, fenced by `transactional.id` and by epoch; with `transactions = false`, records acknowledged by the brokers and no position of its own |
| `KafkaExportedSessions` | reads the topics back as a consumer must, read committed, for `radiusward admin verify-export`: the newest version of every session, and the TACACS+ records once per event id |

One batch, one transaction:

1. refuse a batch of an older lease epoch than the checkpoint's (`FencedException`); skip one this epoch committed already;
2. send the events (mode `sessions+events`) keyed by session, NAS-wide ones by `nas:<nas id>`, and the session
   snapshots keyed by session, with the headers `radiusward-type`, `radiusward-version` and `radiusward-event-id`;
   in every mode, the TACACS+ accounting records to `topic.tacacs`, keyed `device:<id>:<task_id>` (`device:<id>`
   without a `task_id`) so a task's records keep their order, with the same headers (`radiusward-type` is `tacacs`);
3. send `<position> <epoch>` keyed by the sink's name to the checkpoint topic;
4. commit. A newer producer of the same `transactional.id` (the next lease owner) makes the commit fail: the sink
   reports `FencedException` and closes its producer.

On open the producer's `initTransactions` fences every earlier producer of the sink and ends its open transaction;
then the sink reads its last committed checkpoint record and resumes there (`storedPosition()`).

## Configuration

```properties
export.sinks = stream
sink.stream.type = kafka
sink.stream.bootstrap.servers = kafka-1:9092,kafka-2:9092,kafka-3:9092
sink.stream.mode = sessions+events                  # default: sessions
sink.stream.topic.sessions = radiusward.sessions    # the defaults
sink.stream.topic.events = radiusward.events
sink.stream.topic.tacacs = radiusward.tacacs        # TACACS+ accounting records, every mode (ADR 0070)
sink.stream.topic.checkpoints = radiusward.checkpoints
sink.stream.transactional.id = radiusward-stream    # default: radiusward-<sink>
sink.stream.transactions = true                     # false: no transactions, no position of its own
sink.stream.create.topics = false                   # true: create missing topics with the two keys below
sink.stream.partitions = 6                          # with create.topics; default: the brokers'
sink.stream.replication.factor = 3                  # with create.topics; default: the brokers'
sink.stream.kafka.security.protocol = SASL_SSL      # sink.<name>.kafka.*: any Kafka client setting
```

Without `create.topics` the topics must exist: `radiusward.sessions` and `radiusward.checkpoints` compacted, the
checkpoint topic with one partition. `sink.<name>.kafka.*` refuses the settings the sink manages (`acks`,
`enable.idempotence`, `transactional.id`, serializers, `isolation.level`, …); all of them:
[the sink's page](../../docs/sinks/kafka.md#configuration).

## Requirements

Java 25. Apache Kafka 2.1 or newer (what the 4.x client supports), or a service compatible with its transactions.
The tests run against the official `apache/kafka` image with Testcontainers: skipped without Docker, required in CI
(`-Dradiusward.require.docker=true`).

## Learn more

- [The Kafka sink](../../docs/sinks/kafka.md): what goes where, rules for consumers, installing, configuration
- [ADR 0069: Kafka sink](../../docs/adr/0069-kafka-sink.md), [ADR 0017: exporter](../../docs/adr/0017-exporter.md)
- [Writing a sink](../../docs/sinks/writing-a-sink.md)
- [`radiusward-export-api`](../../export-api/README.md), [`radiusward-sink-file`](../file/README.md),
  [`radiusward-sink-postgres`](../postgres/README.md)

## License

Apache-2.0.

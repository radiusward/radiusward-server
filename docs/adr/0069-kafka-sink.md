# ADR 0069: A Kafka sink with Kafka transactions as its checkpoint

Status: Accepted (2026-12-04), amended 2026-12-05: the sink ships as a plug-in, not in the image. Phase 3b. Plan: [plans/kafka-sink.md](../plans/kafka-sink.md). Refines ADR 0007 and
ADR 0017.

## Context
Kafka is the hub when several systems need radiusward's accounting: export once, consume many times (billing, a
warehouse, fraud checks). The roadmap plans a Kafka sink for Phase 3b. The exporter asks every sink for two things
whatever the store (ADR 0017): events written **once** (insert if absent by `eventId`) and sessions that never move
back (update only if newer by `projectionVersion`), with a checkpoint that resumes exactly where the data ends and a
lease epoch that fences an exporter which lost its lease. Kafka has no conditional writes, so neither rule can be
checked by the broker; it does have transactions across partitions and topics, producer fencing by
`transactional.id`, and compacted topics.

## Decision
- **One Kafka transaction per batch**, holding the batch's records and one checkpoint record (`toPosition`, lease
  `epoch`). Consumers that read with `isolation.level=read_committed` see a batch completely or not at all. The sink
  reports `CheckpointStyle.TRANSACTIONAL`; on open it reads the last committed checkpoint record of its name and
  returns it from `storedPosition()`. `write` returns after `commitTransaction`, with `acks=all` and idempotence on:
  durable as far as the topic's replication and `min.insync.replicas` make it.
- **Fencing on two layers:** every exporter of a sink uses the same `transactional.id` (`radiusward-<sink>` by
  default), so a new owner's `initTransactions` fences the old producer and its commit fails; the sink reports that
  as `FencedException`. Independently, a batch with an older lease epoch than the stored checkpoint's is refused, as
  in the file and PostgreSQL sinks.
- **Topics:**

  | Topic (default name) | Key | Cleanup | Records |
  |---|---|---|---|
  | `radiusward.sessions` | `sessionKey` | compact | the session snapshot of every change |
  | `radiusward.events` (mode `sessions+events`) | `sessionKey`; `nas:<nasId>` for NAS-wide events | delete (retention) | every exported event |
  | `radiusward.checkpoints` | the sink's name | compact, one partition | position and epoch; the sink's own |

  Both data topics key by session, so everything about a session stays in one partition in log order. The roadmap's
  `key = event_id` is replaced: it spreads a session's events over partitions and loses their order, and
  deduplication does not need the key (below).
- **Values** are the JSON records the file sink writes, moved to `export-api` as `ExportJson` so both sinks produce
  the same bytes: `{"type":"session",…}` and `{"type":"event",…}` with the typed common values and the canonical
  attribute JSON. Headers carry `radiusward-type`, `radiusward-version` (the session's `projectionVersion`, the
  event's log position) and, on events, `radiusward-event-id`, so consumers can route and deduplicate without parsing.
- **The two rules move to the consumer**, documented in [the sink's page](../sinks/kafka.md): read committed, keep a
  session snapshot only if its `version` is newer than the one held, deduplicate events by `event_id`. Within a
  transaction nothing repeats; repeats appear only after `radiusward admin resync`, and only as an unbroken tail of the
  log, so the newest snapshot of every session is again the last record of its key and compaction keeps it.
- **Without transactions** (`transactions = false`, for brokers or services that do not offer them): the sink reports
  `IDEMPOTENT_REPLAY`, stores no position (`storedPosition()` = -1) and the exporter resumes from the cluster's
  checkpoint (`ExportDecisions.startPosition`). After a crash or a lease handover the last batches can be sent again;
  the consumer rules make that harmless.
- **Settings** under `sink.<name>.*`: `bootstrap.servers`, `mode`, the three topic names, `transactions`,
  `transactional.id`, `create.topics` (with `partitions` and `replication.factor`), and `kafka.*` passed to the
  producer unchanged (TLS, SASL, MSK IAM, Event Hubs) so that no authentication scheme needs code of its own.
  `buffer.memory` defaults to 8 MiB instead of the client's 32 MiB, for the 1 GiB member (ADR 0004).
- **Packaging:** a module `sinks/kafka` with `org.apache.kafka:kafka-clients` (Apache-2.0) as its only new runtime
  dependency, never in the server, the cluster service or the hot path. *Amended 2026-12-05:* it is **a plug-in, not
  part of the image or `radiusward.jar`**, so operators who do not use Kafka carry none of it. Each release attaches
  `radiusward-sink-kafka-<version>-plugin.zip`: the sink's jar and the libraries the member does not have
  (`kafka-clients`, its compression libraries, `slf4j-api` and Log4j's slf4j bridge, so the client logs into the
  member's Log4j2). It is unpacked into `export.plugins.dir`; for Kubernetes the image
  `ghcr.io/radiusward/radiusward-sink-kafka:<version>` holds the same jars on top of the radiusward image of that
  version (a node pulls only their layer, and the init container has a shell to copy them), which the Helm chart copies
  into the plug-in directory before the member starts (`node.export.kafka.enabled`). Embedded radiusward and tests take `radiusward-sink-kafka` from Maven.
- **Tests** against the official `apache/kafka` image (KRaft) through Testcontainers, skipped locally without Docker
  and required in CI: the guide's four (every batch twice, an older epoch after a newer one, sessions out of order, a
  connection killed mid-batch), a second producer with the same `transactional.id`, the mode without transactions,
  topic creation, the checkpoint read back after a restart. `admin verify-export` learns to read the topics, and a
  nightly fault-injection scenario kills the leader under load with a Kafka sink attached.

## Alternatives
- **Idempotent replay only:** simpler, but every crash would repeat a batch for consumers; transactions give the same
  exactly-once view the database sinks give, at the cost of one commit per batch (milliseconds, against the default
  `batch.linger` of 200 ms).
- **Kafka Connect from the PostgreSQL sink or the files:** works today without new code, but needs a database or a
  shared directory and a Connect cluster between radiusward and Kafka; the direct sink needs neither.
- **Avro or Protobuf with a schema registry:** later, if asked for; JSON matches the file sink and needs no registry.
- **In the image** (the first decision): simpler to enable, but every image would carry about 20 MB and every
  vulnerability report against `kafka-clients`, also where Kafka is not used. Memory was never the concern: unused
  classes are not loaded.

## Consequences
- One new runtime dependency in one plug-in, outside the image: about 20 MB (`kafka-clients` 10.7 MB, and its compression
  libraries zstd-jni 6.2 MB, snappy-java 2.3 MB, lz4-java 0.9 MB, the first two with native code for amd64 and arm64).
- Consumers carry the two rules; the page states them, and `ExportJson` defines the record once for files and Kafka.
- Operators size the brokers' transaction log (`transaction.state.log.replication.factor`,
  `transaction.state.log.min.isr`) like any transactional producer's.
- Optional integrations with heavy dependencies follow the same rule: plug-ins outside the image
  ([CONTRIBUTING.md](../../CONTRIBUTING.md#project-rules)).
- The roadmap's Kafka row changes from `key = event_id` to the session key with `event_id` in a header.

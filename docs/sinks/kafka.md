# Kafka sink

**Status: done** ([ADR 0069](../adr/0069-kafka-sink.md), [plan](../plans/kafka-sink.md)); released in 0.2.0.
The sink is a plug-in, not part of the image: each release attaches it as a zip to unpack into the plug-in directory,
and the Helm chart installs it with `node.export.kafka.enabled`. A nightly fault-injection test kills the member that
exports to Kafka under load and checks that every acknowledged session is in Kafka.

The Kafka sink publishes radiusward's committed accounting to Apache Kafka, or to a service that speaks its
protocol: Redpanda, Amazon MSK, Azure Event Hubs. It is the hub when several systems need the data: export once,
consume many times.

## What goes where

| Topic (default name) | Key | Cleanup | Records |
|---|---|---|---|
| `radiusward.sessions` | session key | compact | the snapshot of a session after every change |
| `radiusward.events` | session key; `nas:<nas id>` for Accounting-On/Off | delete (retention) | every exported event, only with `mode = sessions+events` |
| `radiusward.tacacs` | `device:<device id>:<task_id>`, or `device:<device id>` without a task | delete (retention) | every TACACS+ accounting record, in every mode ([ADR 0070](../adr/0070-tacacs-plus.md)) |
| `radiusward.checkpoints` | the sink's name | compact, one partition | the sink's position; not for consumers |

The values are the same JSON records the [file sink](../../sinks/file/README.md) writes, one per Kafka record:

```json
{"type":"session","session_key":"…","version":4096,"nas_id":3,"acct_session_id":"s-1","state":"active",
 "close_cause":"none","status_type":3,"session_seconds":600,"input_octets":1000,"output_octets":2000,
 "last_received_at":"2026-01-01T00:00:00Z","started_at":"2025-12-31T23:50:00Z","stopped_at":null,
 "user_name":"alice","framed_ip":"100.64.0.10", …}
```

Events add `event_id`, `log_position`, `committed_at`, `outcome` and the canonical attribute JSON
(`attribute_format`, `attributes`). TACACS+ records are `{"type":"tacacs",…}` with the record type, user, port, remote address, `task_id` and every
argument in order. Every record has the headers `radiusward-type` (`session`, `event` or `tacacs`) and
`radiusward-version` (a session's `version`, an event's log position); events also have `radiusward-event-id`.

Everything about one session lands in one partition, in the order the cluster committed it.

## Checking the export

`radiusward admin verify-export` compares an acknowledgement log (`radclient load --ack-log`) with the sessions topic,
read as a consumer must: committed records, the newest version of every session. It takes the sink's settings and
plug-in directory from the members' configuration and loads the plug-in itself:

```bash
radiusward admin verify-export --config /etc/radiusward/cluster.properties --sink kafka \
    --ack-log acks.csv --nas-id 1001 [--members m0,m1,m2]      # --members: also equal to the replicated sessions
radiusward admin verify-export --config /etc/radiusward/cluster.properties --sink kafka \
    --tacacs-ack-log tacacs-acks.csv --nas-id 1001               # TACACS+ records, once per event id
```

## Rules for consumers

1. **Read committed:** `isolation.level=read_committed`. The sink writes each batch in one Kafka transaction; an
   aborted one (a crash, a lease handover) is never seen.
2. **Sessions: keep the newest.** Store a session snapshot only if its `version` is greater than the one you hold.
3. **Events: deduplicate by `event_id`.**

Within transactions nothing repeats. Records repeat only after `radiusward admin resync` (which replays from an older
position) or with `transactions = false`, and the two rules make that harmless. A replay is always an unbroken tail
of the log, so the newest snapshot of a session is again the last record of its key, which compaction keeps.

## Installing

The sink is a plug-in, not part of the image or `radiusward.jar`, so deployments without Kafka carry none of it.

- **Bare metal, systemd:** unpack `radiusward-sink-kafka-<version>-plugin.zip` from the
  [release](https://github.com/radiusward/radiusward-server/releases) into the members' `export.plugins.dir`
  (default `/opt/radiusward/plugins`; mount it into the containers). Use the zip of the same version as the members.
  The log shows `sink plug-ins from /opt/radiusward/plugins: 7 jar(s)` at start and `sink <name> (kafka) open` once
  the sink runs.
- **Compose:** unpack the zip into `deploy/compose/plugins` and add
  [`compose.kafka.yaml`](../../deploy/compose/compose.kafka.yaml), which also starts a single-node Kafka to try it
  with ([docker.md](../operations/docker.md#kafka-export)).
- **Kubernetes:** `node.export.kafka.enabled: true` in the Helm chart. An init container runs the image
  `ghcr.io/radiusward/radiusward-sink-kafka:<version>` (the zip's jars on top of the radiusward image of the same
  version, so a node pulls only their ~20 MB layer) and copies the jars into the members' plug-in directory before
  they start ([kubernetes.md](../operations/kubernetes.md#kafka-export)).
- **Embedded radiusward and tests:** the Maven dependency `io.radiusward:radiusward-sink-kafka`.

## Configuration

```properties
export.sinks = stream
sink.stream.type = kafka
sink.stream.bootstrap.servers = kafka-1:9092,kafka-2:9092,kafka-3:9092
sink.stream.mode = sessions+events                  # default: sessions
sink.stream.topic.sessions = radiusward.sessions    # the defaults
sink.stream.topic.events = radiusward.events
sink.stream.topic.tacacs = radiusward.tacacs
sink.stream.topic.checkpoints = radiusward.checkpoints
sink.stream.transactional.id = radiusward-stream    # default: radiusward-<sink>
sink.stream.transactions = true                     # false: for brokers without transactions, see below
sink.stream.create.topics = false                   # true: create missing topics, with the next two if given
sink.stream.partitions = 12                         # default: the brokers' num.partitions
sink.stream.replication.factor = 3                  # default: the brokers' default.replication.factor
sink.stream.kafka.security.protocol = SASL_SSL      # sink.<name>.kafka.* goes to the Kafka clients unchanged
sink.stream.kafka.sasl.mechanism = SCRAM-SHA-512
```

Secrets stay out of the file: reference the environment, `sink.stream.kafka.sasl.jaas.config = ${env:KAFKA_JAAS}`
([configuration](../configuration.md); for plug-in settings an environment variable only overrides a key the file
has). The producer's `buffer.memory` defaults to 8 MiB to fit the member's memory budget; `kafka.buffer.memory`
raises it, and `kafka.compression.type` (`zstd`, `lz4`, `snappy`, `gzip`) compresses the records.

`sink.<name>.kafka.*` takes any Kafka client setting except those the sink sets itself, which it refuses at start:
`bootstrap.servers` (use `sink.<name>.bootstrap.servers`), `acks`, `enable.idempotence`, `transactional.id` (use
`sink.<name>.transactional.id`), the serializers and deserializers, `isolation.level`, `enable.auto.commit` and
`allow.auto.create.topics`.

**Topics:** with `create.topics = true` the sink creates the topics it writes to that do not exist yet, on every
start: `radiusward.sessions` and `radiusward.checkpoints` compacted, the checkpoint topic with one partition, the
events topic only with `mode = sessions+events`. Existing topics are left as they are. Without it the topics must
exist, and a missing checkpoint topic stops the sink with a message saying so. A topic created just before the sink
starts may take a moment to show in a broker's metadata: the sink waits up to 5 seconds for it before calling it
missing.

**Without transactions** (`transactions = false`): the sink keeps no position of its own and resumes from the
cluster's checkpoint, so after a crash or a lease handover the last batches can arrive again. A batch counts as written once
the brokers have acknowledged every record of it. Use it only where the broker offers no transactions; the consumer
rules cover the repeats.

**Metrics:** the exporter's per-sink metrics apply as to every sink (`radiusward_export_rows_total`,
`radiusward_export_errors_total`, `radiusward_export_lag_seconds`, … with `sink="stream"`); the Kafka client's own
metrics are not exported.

## Brokers

- Topics: replication factor 3 and `min.insync.replicas = 2` for the data topics, so `acks=all` means two copies.
  `radiusward.sessions` and `radiusward.checkpoints` must be compacted; with `create.topics = true` the sink creates
  them so.
- Transactions: the brokers' transaction log (`transaction.state.log.replication.factor`,
  `transaction.state.log.min.isr`) sized as for any transactional producer.
- The sink's principal needs write on the three topics, read on `radiusward.checkpoints` and the transactional id
  (`TransactionalId` resource), and `IdempotentWrite` on the cluster.

# Writing a sink

A sink is a plug-in that writes exported accounting to one kind of store. The exporter does everything hard —
reading only committed log, deciding outcomes with the cluster's state machine, batching, retries, the lease,
checkpoints, lag — so a sink only has to write a batch durably ([ADR 0017](../adr/0017-exporter.md)).

## The API (`export-api`)

```java
public final class MySinkProvider implements SinkProvider {           // META-INF/services/io.radiusward.export.SinkProvider
    public String type() { return "mystore"; }                          // sink.<name>.type = mystore
    public AccountingSink create() { return new MySink(); }
}

public final class MySink implements AccountingSink {
    public void open(SinkContext context) { … }                         // settings: context.settings() = sink.<name>.*
    public CheckpointStyle checkpointStyle() { return CheckpointStyle.TRANSACTIONAL; }
    public long storedPosition() { … }                                  // -1 if none
    public void write(Batch batch) throws FencedException { … }         // durable when it returns
    public void close() { … }
}
```

A `Batch` holds the log range (`fromPosition`, `toPosition`], the lease `epoch`, the applied events
(`ExportEvent`), at most one `SessionSnapshot` per session, and the TACACS+ accounting records (`TacacsRecord`,
[ADR 0070](../adr/0070-tacacs-plus.md)) in every storage mode. A sink written before them compiles unchanged (the
7-argument `Batch` constructor stays) and simply does not store them; `ExportJson.tacacs(out, record)` renders one. `SinkContext.attributes()` decodes the raw
attributes: `common(raw)` for typed columns, `json(raw, exclude)` for the canonical JSON. A sink that writes bytes
(a file, a message, a COPY stream) can use `writeJson(raw, exclude, out)` and `ExportJson.event(out, …)` /
`session(out, …)` instead: the same JSON as UTF-8 in a `JsonBytes` it reuses, without a string per event
([ADR 0071](../adr/0071-exporter-allocation.md) X4).

## The two rules

| | Rule | Why |
|---|---|---|
| events | **insert if absent** by `eventId` | after a crash or a lease handover the last batch can be written again |
| TACACS+ records | **insert if absent** by `eventId`, the record key | the same; and a record a device sends again long after is committed again, with the same key |
| sessions | **update only if newer** by `projectionVersion` | replays and late batches must never move a session back |

`stoppedAt` is when the session ended: its Stop, the NAS's Accounting-On/Off, or for `IDLE_TIMEOUT` (lost Stop) and
`OPERATOR` (closed by an operator because its NAS no longer had it, [ADR 0082](../adr/0082-closing-a-session-its-nas-no-longer-has.md))
its last event. `nasId` is the configured NAS entry and `nasDevice` the device behind it when the entry sets `identity`
([ADR 0019](../adr/0019-nas-device-identity.md)); keep a session's first `nasId`, and its stored `nasDevice` when a
snapshot carries none. `virtualServer` is the virtual server the requests arrived on
([ADR 0074](../adr/0074-virtual-servers.md)): `default`, or another's name; a closure does not know it (`null`), so keep
the stored one, as for `nasDevice`. Values a session snapshot does not carry (`null`: a closure has no session id or attributes) keep what the store
has; a value it carries replaces the stored one. That includes `startedAt`: the Start's Event-Timestamp, or for a
session first seen by an Interim or Stop that event's time minus its session time, replaced when the late Start
arrives. Events carry the state machine's outcome: `APPLIED`, `STALE` (older than the session's progress) or
`MERGED` (a late Start that only completed the session). The JSON format is defined once (`Attributes.JSON_FORMAT`); store it as-is in the store's best JSON type.

## Checkpoints

- **Transactional:** store `toPosition` and `epoch` with the data in one transaction and refuse the write when a
  newer epoch is stored (`FencedException`). `storedPosition()` returns it; the exporter resumes there.
- **Idempotent replay** (stores without multi-row transactions): write the data, then the checkpoint; after a crash
  the last batch is written again, which the two rules make harmless. Fence the checkpoint row by epoch where the
  store allows a conditional write.

## How common stores map

| Store | Insert if absent | Update only if newer |
|---|---|---|
| PostgreSQL | `ON CONFLICT DO NOTHING` | `ON CONFLICT DO UPDATE … WHERE v < EXCLUDED.v` |
| MySQL / MariaDB | `INSERT IGNORE` | `ON DUPLICATE KEY UPDATE c = IF(VALUES(v) > v, VALUES(c), c)` |
| SQL Server, Oracle, Db2, Firebird | `MERGE … WHEN NOT MATCHED` | `MERGE … WHEN MATCHED AND t.v < s.v` |
| SQLite | `INSERT OR IGNORE` | `ON CONFLICT DO UPDATE … WHERE` |
| Cassandra / ScyllaDB | same primary key = same row | `USING TIMESTAMP <projectionVersion>` |
| DynamoDB | `attribute_not_exists(event_id)` or identical overwrite | `ConditionExpression v < :v` |
| Kafka | one transaction per batch with the checkpoint; `eventId` in a header for consumers | compacted topic keyed by session; consumers keep the newest version ([ADR 0069](../adr/0069-kafka-sink.md)) |

## Packaging and licences

Build the plug-in against `export-api` only and put the jar (with its driver) into `export.plugins.dir`. The
radiusward image is Apache-2.0 and bundles a driver only when its licence allows it; drivers under GPL or
proprietary licences (MySQL Connector/J, Oracle, Db2) ship with the plug-in, installed by the operator. A sink with
heavy dependencies stays outside the image even when its licence would allow it, as the Kafka sink does
([ADR 0069](../adr/0069-kafka-sink.md)).

How the member loads plug-ins: every `.jar` in `export.plugins.dir` goes onto **one** class loader whose parent is
the member's own, and the member's classes win (parent first). So:

- leave out what the member has: `export-api`, `units`, the codec and dictionaries, Agrona, Log4j's API;
- bring the rest, including `slf4j-api` and Log4j's slf4j bridge (`log4j-slf4j2-impl`) if a library logs through
  slf4j: `radiusward.jar` has neither, and the bridge sends the library's logging into the member's Log4j2;
- all plug-ins in the directory share the loader: two plug-ins that need different versions of one library clash;
- the sink's thread has the plug-in loader as its context class loader, so libraries that look classes up through it
  (the Kafka client, JDBC's `DriverManager`) find the plug-in's.

A member started in code (an embedded one, a test) also takes sinks that are not plug-ins:
`SinkProvider.of("mine", () -> new MySink())` in its `ExportConfig` (`withProviders(...)`), with `sink.<name>.type =
mine` as for a plug-in. The exporter runs it with the same contract, position and lease, so the class runs unchanged
as a plug-in later. A type given in code must not also be a plug-in's.

## Reading back

A provider may also implement `exportedSessions(SinkContext)`: the stored session for a key (stopped, session
seconds), read the way the store's consumers would. `radiusward admin verify-export --config <the members' file>
--sink <name>` then checks the sink against an acknowledgement log and the replicated state. Without it, the command
says the type cannot be read back. The Kafka sink's is an example (newest version per session, read committed).
`tacacsRecords(deviceId, taskId)` reads TACACS+ records back the same way (their types in log order, one per event
id), for `verify-export --tacacs-ack-log`; its default says the store cannot.

## Testing

Extend `AccountingSinkContract` (in `export-api`'s test jar, `<type>test-jar</type>`) and give it `openSink()`, a
sink on a fresh store for each test. It checks what every sink promises through the sink API alone: a new store has
no position and a reopened sink resumes from the one it stored, an older epoch is fenced also after a reopen, and the
same batch twice leaves the position as it was. The file, PostgreSQL and Kafka sinks' tests extend it.

What your sink stored is yours to check. Use the file sink (`sinks/file`) and the PostgreSQL sink (`sinks/postgres`,
`PostgresSinkTest`) as references: write every batch twice, write an older epoch after a newer one, write sessions out
of order, and kill the connection mid-batch, then look at the rows.

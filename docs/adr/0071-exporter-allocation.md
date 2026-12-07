# ADR 0071: Exporter allocation: decode each record once, bytes to the database

Status: Proposed (2026-12-07). Refines ADR 0017 and ADR 0018.

## Context
The exporter runs inside a cluster member (ADR 0017), so what it allocates and computes competes with consensus for
that member's CPU: in the `small` profile one CPU per member, which the kernel enforces in 100 ms periods (the
benchmark now records that throttling per step). A flight recording of the exporting member under 12,000 accounting
records/s, after the PostgreSQL sink's COPY text no longer makes strings per column (#58), still shows **848 MiB
allocated in 45 s**, most of it in three places:

| Where | Allocated in 45 s | Why |
|---|---|---|
| `Attributes.common` → `AttributeValues.string` | ~350 MiB | each text attribute (User-Name, Calling-Station-Id, …) becomes a `byte[]` copy and a `String`, and every record is decoded **twice**: once for its event, once for its session snapshot, from the same `byte[]` |
| PostgreSQL driver, `CopyManager.copyIn(String, Reader)` | ~120 MiB | the driver reads our characters into `String`s and encodes them to UTF-8 again, although the attributes arrived as UTF-8 bytes |
| `BatchBuilder.onCommand` | ~113 MiB | a `byte[]` copy of each event's raw attributes (the log buffer is reused, the batch outlives it), the event and snapshot records, their UUIDs |

How the attribute text is produced today: `new String(bytes, UTF_8)` (an invalid sequence becomes U+FFFD), then
U+0000 removed. The PostgreSQL driver always talks UTF-8 to the server (`client_encoding` is fixed by the driver).

## Decision
Three steps, each its own change, measured before and after with the same recording; the third is decided after the
first two are measured.

- **X1 Decode each record once.** `Attributes` keeps the `Common` values it decoded during the current batch, by the
  identity of the `byte[]` (an event and its session snapshot share one array), in an identity map bounded by the
  batch size. The exporter clears it before each batch (a new public `Attributes.newBatch()`, called by the sink
  runner), so a sink changes nothing: the PostgreSQL, file and Kafka sinks all decode once. `json` gets the same
  cache. No record or SPI changes; `Attributes` stays one per sink thread.
- **X2 Bytes to the database.** The PostgreSQL sink's `CopyText` writes UTF-8 bytes into its reused buffer and hands
  them to the driver with `CopyManager.copyIn(sql)` → `CopyIn.writeToCopy(bytes, offset, length)`, so the driver
  converts nothing. Text attributes are copied **straight from the raw attribute bytes** when they are valid UTF-8 and
  hold no character COPY escapes and no U+0000; any other value goes through today's path (decode, remove U+0000,
  escape, encode), so the bytes written are identical in every case. For that, `Attributes` gains an additive,
  allocation-free view: `Attributes.Fields fields(byte[] raw)`, the offsets and lengths of the common attributes in
  `raw`, valid until the next call. The JSON column is written into the same buffer by
  `Attributes.writeJson(raw, names, ByteSink)` (also additive) instead of a `String` per event.
- **X3 The per-event copy of raw attributes** stays for now: avoiding it means batch-scoped slices instead of the
  `byte[] rawAttributes` the public `ExportEvent` and `SessionSnapshot` records expose, an API change for plug-in
  sinks. After X1 and X2 are measured, if that copy is still a large share, it is proposed for a minor release with a
  release note (the export API's stability rule allows that before 1.0), with a compatibility accessor kept.

## Alternatives
- **Cache the decoded values inside the records** (a lazy field): the records are public Java records; a new
  component changes their canonical constructors, an API change for the gain X1 gets without one.
- **Pool the `byte[]` copies**: a sink may keep a reference past `write` (a plug-in we do not know), so a pooled array
  could change under it. Not safe for a public SPI.
- **Binary COPY** (PostgreSQL's binary format): avoids text formatting entirely, but ties the sink to the server's
  internal representations (timestamps, numerics) and their versions; text COPY with bytes gets most of the gain.

## Consequences
- Expected: X1 removes about half of the ~350 MiB (the second decode); X2 removes the ~120 MiB in the driver and most
  of the rest of the text attributes' strings; together the exporting member's allocation should fall from 848 to
  roughly 400 MiB per 45 s at this load, with fewer collections and less CPU taken from consensus. The numbers decide
  each step, not this estimate.
- `export-api` grows by additive methods only (`Attributes.newBatch`, `Attributes.fields`, `Attributes.writeJson`, a
  small `ByteSink` interface); existing sinks compile and behave unchanged.
- Tests: for X2, the bytes the new path writes equal the encoding of what the old path wrote, for fixed cases (escapes,
  U+0000, invalid UTF-8, multi-byte characters, empty and absent attributes) and for fuzzed attribute sections; the
  sink's integration tests against PostgreSQL unchanged; for X1, a record's event and snapshot decode once (counted),
  and a new batch decodes again.

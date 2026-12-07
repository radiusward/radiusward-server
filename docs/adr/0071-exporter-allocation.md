# ADR 0071: Exporter allocation: bytes to the database

Status: Accepted (2026-12-07), after measuring each step: X2 implemented, X1 measured and dropped. X3 planned
(2026-12-07): the export API changes once, before it is published to Maven Central. Refines ADR 0017 and ADR 0018.

## Context
The exporter runs inside a cluster member (ADR 0017), so what it allocates and computes competes with consensus for
that member's CPU: in the `small` profile one CPU per member, which the kernel enforces in 100 ms periods (the
benchmark records that throttling per step). A flight recording of the exporting member under 12,000 accounting
records/s, after the PostgreSQL sink's COPY text no longer makes strings per column (#58), still showed about
**800 MiB allocated in 45 s**, most of it in three places:

| Where | Allocated in 45 s | Why |
|---|---|---|
| `Attributes.common` → `AttributeValues.string` | ~350 MiB | each text attribute (User-Name, Calling-Station-Id, …) becomes a `byte[]` copy and a `String` |
| PostgreSQL driver, `CopyManager.copyIn(String, Reader)` | ~120 MiB | the driver reads our characters into `String`s and encodes them to UTF-8 again, although the attributes arrived as UTF-8 bytes |
| `BatchBuilder.onCommand` | ~113 MiB | a `byte[]` copy of each event's raw attributes (the log buffer is reused, the batch outlives it), the event and snapshot records, their UUIDs |

How the attribute text is produced: `new String(bytes, UTF_8)` (an invalid sequence becomes U+FFFD), then U+0000
removed. The PostgreSQL driver always talks UTF-8 to the server (`client_encoding` is fixed by the driver).

A correction to the first version of this ADR: it said every record is decoded twice, once for its event and once for
its session snapshot. That holds only for `mode=sessions+events`. In the default `mode=sessions` the sink writes
session snapshots only, and each record is decoded once.

## Decision
- **X2 Bytes to the database (implemented).** The PostgreSQL sink's `CopyText` writes the COPY data as UTF-8 bytes
  into a buffer it reuses from batch to batch and hands them to the driver with `CopyManager.copyIn(sql)` →
  `CopyIn.writeToCopy`, so the driver converts nothing. The common text attributes are copied **straight from the raw
  attribute bytes** when they are well-formed UTF-8 (RFC 3629, as the JDK decodes: no overlong forms, no surrogates,
  nothing above U+10FFFF), with COPY's escapes applied and U+0000 left out on the way; any other value goes through a
  `String` (decode, which replaces malformed sequences, then escape and encode), so the bytes written are those of
  the decoded string in every case. For that, `export-api` gains an additive, allocation-free view:
  `Attributes.fields(byte[] raw)` returns `Attributes.Fields`, the offsets and lengths of the common text values in
  `raw`, the two IPv4 addresses as numbers and the terminate cause, decoded exactly as `common` decodes them, in one
  reused instance valid until the next call. The JSON attributes column is still one `String` per event, encoded into
  the same buffer: a byte-level JSON writer is left until a measurement shows it worth its code.
- **X1 Decode each record once per batch (measured, dropped).** An identity cache of decoded values per batch, cleared
  by the exporter. It removed nothing in the default `sessions` mode (exporter allocation 787 → 784 MiB per 45 s at
  12,000 records/s) and 14 % in `sessions+events` (1,523 → 1,312 MiB), with no change in CPU, in return for a
  contract on a public API (a batch's attribute arrays must not change). Not worth it.
- **X3 The per-event copy of raw attributes (planned).** After X2 the exporter thread allocates about 272 MiB per 45 s
  at 12,000 records/s; half of it, 136 MiB, is the `byte[]` copy of each event's raw attributes (`BatchBuilder` copies
  them out of the log buffer, which is reused, because the batch outlives it). Avoiding the copy changes what the
  public records expose. No sink outside this repository exists yet and the export API is not yet on Maven Central, so
  it changes now, once, in a minor release with a release note (the stability rule allows that before 1.0):
  - **`RawAttributes`**, a new read-only view in `export-api`, replaces `byte[] rawAttributes` in `ExportEvent` and
    `SessionSnapshot` (still `null` for a snapshot without an event of its own): `length()`, `get(i)`,
    `copyTo(from, target, at, length)`, `toArray()` (an owned copy) and `writeTo(OutputStream)`; `equals` and
    `hashCode` by content.
  - **Borrowed until `write` returns.** The exporter appends the raw attributes of a batch to one buffer of its own and
    the views point into it. A sink that keeps attributes past `write` calls `toArray()`. A view used after its batch
    was written throws `IllegalStateException` (each view carries the buffer's generation, checked on every access), so
    a mistake fails loudly instead of reading another batch's bytes.
  - **Two buffers alternate**: the one of the batch being written (retries included) is reused only after the write
    succeeded, while the next batch fills the other.
  - **Compatibility**: the records keep a constructor that takes a `byte[]` (wrapped as an owned view that never
    expires) for tests and tools; `Attributes.common`, `json` and `fields` gain overloads that take a `RawAttributes`.
  - **What changes where**: the PostgreSQL, Kafka and file sinks and `ExportJson` read the view during `write`; the
    RADIUS forwarding sink already builds its own request inside `write`; the embedded server's `RecordingSink` keeps
    events (`accounting()`, `onAccounting`) and stores and hands out copies (`ExportEvent.withOwnedAttributes()`). The
    JUnit extension, built on the embedded server, needs nothing.
  - **Tests**: the bytes every sink writes are unchanged (their integration tests); a view used after its batch throws;
    retries and two alternating batches read their own bytes; the embedded server's recorded events stay readable after
    later batches.
- **X3b Reuse the Acct-Session-Id strings (not planned).** Another 54 MiB per 45 s is a `String` decoded per record for
  the Acct-Session-Id. Reusing them means keeping one per active session on the exporting member, tens of MB at the
  500,000 sessions the large profile carries, for about 1 MiB/s less garbage: not worth it unless a measurement says
  otherwise.

## Alternatives
- **Cache the decoded values inside the records** (a lazy field): the records are public Java records; a new
  component changes their canonical constructors, an API change for even less than X1 gave.
- **Pool the `byte[]` copies**: a sink may keep a reference past `write` (a plug-in we do not know), so a pooled array
  could change under it without anyone noticing. X3's views do the same reuse but check their batch on every access
  and fail loudly when kept too long.
- **Keep `byte[]` and add a slice accessor beside it**: every record would still carry the copy for the sinks that read
  the array, so nothing is saved until the array goes; better to change the type once while nobody depends on it.
- **Binary COPY** (PostgreSQL's binary format): avoids text formatting entirely, but ties the sink to the server's
  internal representations (timestamps, numerics) and their versions; text COPY with bytes gets most of the gain.

## Consequences
- Measured with X2, default `sessions` mode, the same 12,000 records/s and recording: the exporter's allocation fell
  from 786 to **281 MiB** per 45 s (the whole member from 805 to 300 MiB), garbage collections from 4 to 2, and the
  exporter thread's CPU from 1.93 % to 1.56 %; every request was answered in both runs.
- X2: `export-api` grows by additive methods only (`Attributes.fields`, `Attributes.Fields`); existing sinks compile
  and behave unchanged. The file and Kafka sinks keep using `common` and `json`.
- X3: a breaking change of `export-api` (`rawAttributes()` returns a `RawAttributes` view, borrowed until `write`
  returns) in the next minor release, with a release note and the migration (`toArray()` where a sink keeps
  attributes); expected to remove most of the remaining 136 MiB of copies per 45 s at this load, measured like X2
  before it is merged.
- Tests: `fields` locates the values `common` returns for 20,000 random attribute sections, malformed ones included;
  the bytes `CopyText` writes for a text attribute equal the encoding of the decoded string with U+0000 removed and
  COPY's escapes, for fixed cases (escapes, U+0000, multi-byte characters, overlong forms, surrogates, values above
  U+10FFFF, cut-short sequences) and 20,000 random byte strings; the sink's integration tests against PostgreSQL pass
  unchanged.

# ADR 0071: Exporter allocation: bytes to the database

Status: Accepted (2026-12-07), after measuring each step: X2 implemented; X1 and X3 implemented, measured and dropped;
X4 implemented (2026-12-09).
Refines ADR 0017 and ADR 0018.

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
- **X4 The attribute JSON as bytes (implemented, 2026-12-09).** Measured with vendor attributes (`radclient load
  --vendor cisco-bng`, a dozen synthetic Cisco AVPairs, 521 bytes of JSON per event), the JSON X2 left as a string
  per event cost the exporter 11× its allocation. `export-api` gains `JsonBytes` (UTF-8 in a buffer a sink reuses),
  `Attributes.writeJson` and byte forms of the `ExportJson` records, the same bytes as the strings they replace:
  names are cached per dictionary entry, quoted once; values go from the raw bytes (well-formed printable UTF-8 copied
  with only quotes and backslashes escaped, else through the string as before); repeated attributes are grouped through
  a reused index instead of a map of lists. The PostgreSQL sink copies the JSON bytes into its COPY data, the file sink
  writes a batch's lines as bytes, the Kafka sink makes each record value from them. `Attributes.json` and the string
  forms of `ExportJson` stay for plug-ins and return the same text. Measured the same way (2,000 accounting
  requests/s, `sessions+events`, `attributes=json`): the exporter thread allocated 144 MiB per 45 s instead of 1,133
  (−87 %), one young collection instead of 6; its CPU did not change measurably.
- **X1 Decode each record once per batch (measured, dropped).** An identity cache of decoded values per batch, cleared
  by the exporter. It removed nothing in the default `sessions` mode (exporter allocation 787 → 784 MiB per 45 s at
  12,000 records/s) and 14 % in `sessions+events` (1,523 → 1,312 MiB), with no change in CPU, in return for a
  contract on a public API (a batch's attribute arrays must not change). Not worth it.
- **X3 Lend the raw attributes as views instead of copying them (implemented, measured, dropped).** After X2,
  `BatchBuilder` still copies each event's raw attributes out of the log buffer (which is reused) into a `byte[]` of
  the event's own. X3 replaced that array in `ExportEvent` and `SessionSnapshot` by a read-only `RawAttributes` view
  into one buffer per batch, borrowed until `write` returns (a view used later threw instead of reading another
  batch's bytes; `toArray()` kept a copy; two buffers alternated; the embedded server's recording sink stored copies).
  It worked, and every test passed, but measured twice at 12,000 records/s in the default `sessions` mode it took the
  exporter's allocation from 281 to only **233 MiB** per 45 s (−17 %, about 1 MiB/s), with the same single collection
  per 45 s: the copies were smaller than the per-type profile suggested (a sample's weight is charged to whichever
  object triggered it), and each view is an object of its own. Not worth a breaking export API change and a lifetime
  rule ("borrowed until `write` returns, keep `toArray()`") that every plug-in author would have to know and that
  fails at runtime under load when forgotten. `rawAttributes()` stays a `byte[]` the record owns. Revisit only if
  memory on the exporting member becomes the measured limit.
- **X3b Reuse the Acct-Session-Id strings (not planned).** Another 54 MiB per 45 s is a `String` decoded per record for
  the Acct-Session-Id. Reusing them means keeping one per active session on the exporting member, tens of MB at the
  500,000 sessions the large profile carries, for about 1 MiB/s less garbage: not worth it unless a measurement says
  otherwise.
- **The JSON attributes, measured with vendor attributes (2026-12-09).** Every measurement above used a load with only
  attributes that have a column, so the JSON of the rest was empty. `radclient load --vendor cisco-bng` adds a dozen
  Cisco AVPairs (synthetic, sized like a broadband gateway's accounting): 521 bytes of JSON per event in PostgreSQL.
  At 2,000 accounting requests/s in `sessions+events` with `attributes=json`, the exporter thread allocated 1,133 MiB
  per 45 s instead of 101 MiB (11×), with 6 young collections instead of none and about 2.6× its CPU samples; most of
  it is `Attributes.json`: a name string per attribute, a string and a builder per value, a map of lists to group
  them. A byte-level JSON writer (the one X2 left for a measurement) is worth its code for such traffic: next step.

## Alternatives
- **Cache the decoded values inside the records** (a lazy field): the records are public Java records; a new
  component changes their canonical constructors, an API change for even less than X1 gave.
- **Pool the `byte[]` copies**: a sink may keep a reference past `write` (a plug-in we do not know), so a pooled array
  could change under it without anyone noticing. Not safe for a public SPI; X3 tried the checked form of this reuse.
- **Keep `byte[]` and add a slice accessor beside it**: every record would still carry the copy for the sinks that read
  the array, so nothing is saved until the array goes.
- **Binary COPY** (PostgreSQL's binary format): avoids text formatting entirely, but ties the sink to the server's
  internal representations (timestamps, numerics) and their versions; text COPY with bytes gets most of the gain.

## Consequences
- Measured with X2, default `sessions` mode, the same 12,000 records/s and recording: the exporter's allocation fell
  from 786 to **281 MiB** per 45 s (the whole member from 805 to 300 MiB), garbage collections from 4 to 2, and the
  exporter thread's CPU from 1.93 % to 1.56 %; every request was answered in both runs.
- X2: `export-api` grows by additive methods only (`Attributes.fields`, `Attributes.Fields`); existing sinks compile
  and behave unchanged. The file and Kafka sinks keep using `common` and `json`.
- The export API keeps its records as they are: no breaking change came out of this ADR.
- Tests: `fields` locates the values `common` returns for 20,000 random attribute sections, malformed ones included;
  the bytes `CopyText` writes for a text attribute equal the encoding of the decoded string with U+0000 removed and
  COPY's escapes, for fixed cases (escapes, U+0000, multi-byte characters, overlong forms, surrogates, values above
  U+10FFFF, cut-short sequences) and 20,000 random byte strings; the sink's integration tests against PostgreSQL pass
  unchanged.

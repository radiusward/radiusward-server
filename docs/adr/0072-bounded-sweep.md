# ADR 0072: Bounded sweep: a mass expiry in steps

Status: Accepted (2026-12-08). State version 9. Refines ADR 0017 (exporter) and ADR 0005 (versioned rules).

## Context
The cluster's housekeeping timer (`service.sweep.interval`, 60 s) removes expired tombstones and closes active sessions
without an event for their idle timeout (a lost Stop). It closed every idle session in one sweep, and each closure is
a row for every sink, which the exporter writes in the batch of the log entry that caused it: it can only checkpoint
between log entries. Its batch limit (`sink.<name>.batch.rows`) was checked before reading, so a read of up to 256
entries could also add any number of rows past it.

When many sessions reach the idle timeout together (a site gone dark, a cluster down for longer than the timeout, or
sessions opened together and left alone), one sweep closes all of them. Measured in the Compose stack with 2M sessions
opened in three minutes and the members' 256 MiB heap: the sweep closed them at once and the exporting member ran out
of heap with 720,000 `SessionSnapshot` rows (88 MiB, with their UUIDs, numbers and attribute copies most of the heap);
the next member to take the lease read the same entries and failed the same way, so two of three members restarted,
twice. A larger heap only moves the limit. The tests never met it: `OverloadIT` opens 2M sessions and measures within
minutes of a 2-hour timeout; the idle tests close a few sessions.

## Decision
- **The cluster closes at most `SWEEP_MAX_IDLE` = 10,000 idle sessions per sweep**, the lowest slots first (the
  smallest session keys first from state version 11, see the correction below); expired
  tombstones are removed without a limit (they are not rows). A sweep that reached the limit reports it
  (`sweepIncomplete`) and the service schedules the next one after `SWEEP_AGAIN_MS` = 100 ms instead of the interval:
  2M expiring sessions close in about 20 s, 10,000 per log entry. A state-machine rule: state version 9, the old
  rule (everything in one sweep) behind `atLeast(9)`, active once every member runs it. Deterministic: the limit, the
  slot order and the schedule follow from the log alone, and the replica applies the same entries.
- **The exporter's log reader stops a poll once the batch is full** (`ClusterLogReader.Listener.full`, Aeron's
  `BREAK` after the entry just delivered), so a batch holds at most `batch.rows` plus one entry's rows: one sweep's
  10,000 closures, or one Accounting-On/Off's.

## Alternatives
- **A larger heap**: moves the limit; 2M is the small profile's maximum, and a larger profile has more sessions.
- **Batches that end inside a log entry**: the checkpoint is a log position, so a part of an entry cannot be
  recorded as written; it would need a sub-position in every sink's stored position, an export API change.
- **Leaving the cluster unbounded and splitting only in the exporter**: the sweep still holds the service for the
  whole expiry (seconds at 2M; a member logged `failed to join catchup log` during it), and every sink still gets one
  entry's 2M rows to write in one batch.
- **Bounding Accounting-On/Off too**: one NAS's sessions, at most tens of thousands; not deferred, a NAS that
  restarted expects its sessions closed now.

## Consequences
- An exporter batch stays below `batch.rows` + 10,000 rows (a few MiB) whatever expires; the service spends at most
  10,000 closures per sweep entry.
- Sessions of a mass expiry close up to about 20 s later per 2M than before; their stop time is unchanged (the last
  event, as before).
- The export lag (`radiusward_export_lag_bytes`, `admin sinks`) counts the sweeps' closures too (2026-12-09): each
  member keeps the position of its last entry with rows for the sinks, accounting or a sweep that closed sessions,
  for what it shows; the export-lag rule (`EXPORT_LAG`) still counts accounting entries only, in the replicated
  state, so no state version. Before, a mass expiry without traffic showed a lag of 0 while its closures were still
  being written.
- Tests: `BoundedSweepTest` (10,000 + 10,000 + 5,000 closures over three sweeps, tombstones not counted, version 8
  unchanged, two machines on the same log agree) and `MassExpiryIT` (25,000 sessions idle before the first sweep,
  exported through a backlog: the largest batch 10,000 rows; 25,000 without the cluster's limit, 25,001 without the
  reader's). Nightly, linux `IdleExpiryIT`: 2M sessions in 1 GiB containers reach a 4-minute idle timeout together,
  no member stops, PostgreSQL ends with 2M closed sessions.

## Correction (2026-12-18): the sessions closed are chosen by key, state version 11

"The slot order follows from the log alone" was wrong. A snapshot holds the sessions without their slots, so a member
restored from one has them packed from slot 0 and no free slots, while a member that ran on gives a new session the
slot it freed last. The two then hold the same sessions in different slots, and above the limit "the lowest slots
first" closed different sessions on each. An Interim for a session closed on one and not on the other is a new
session there and progress here: `firstSeen`, the outcome and the digest differ from then on. An exporter replica
starts from a snapshot too, so a lease moving between two partial sweeps could leave closures never exported. It
needed more than 10,000 sessions idle at once on a cluster where a member had restarted after sessions were freed.

- **From state version 11 a sweep closes the idle sessions with the smallest session keys**, unsigned, and closes
  them in key order: every member has the same keys, whatever their slots. One pass keeps the 10,000 smallest in a
  heap over a scratch array (40 kB, not state); nothing else about the sweep changes, the limit and the schedule
  included. The rule before stays behind `atLeast(11)` for logs applied with it.
- Not chosen: keeping slot numbers and the free list in the snapshot, which is a snapshot format change and makes
  every later use of a slot part of the replicated state.
- Tests in `BoundedSweepTest`: a member restored from a snapshot and one that ran on answer the same Interim alike
  after a sweep over the limit (and differently before version 11); the smallest keys are closed in key order over
  two sweeps; exactly the limit is one complete sweep; keys compare unsigned.

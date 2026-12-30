# ADR 0014: Log purge (spike result)

Status: Accepted (2026-11-08). Implemented in Phase 3 (`LogPurger`).

## Findings (Aeron 1.54.0)
- Open-source Aeron Cluster never deletes log data; `ClusterTool` has `snapshot` but no purge command.
- The building blocks exist: `AeronArchive.purgeSegments(recordingId, newStartPosition)` (moves the start
  of a recording forward to a segment boundary and deletes the files), `detachSegments` /
  `deleteDetachedSegments`; the cluster's `RecordingLog` (`entries()`, `findLastTermRecordingId()`,
  `getLatestSnapshot(serviceId)`) gives the log recording and snapshot positions.
- Recovery needs the latest snapshot plus the log after it. A lagging or new member catches up by replaying
  the leader's log from its own position; data below that position must still exist, or the member has to
  be seeded from a snapshot (ClusterBackup / `seed-recording-log-from-snapshot`).

## Research (2026-11-08)
- **Commercial option: Aeron Premium "Data Retention Regulator"** — a standalone tool (CLI or programmatic,
  not an in-process agent) "for managing the lifetime of data in Aeron Cluster and Aeron Archive to help
  avoid running out of disk space". Policies include `RetainEnoughDataForRecoveryPolicy` ("keeps the last N
  snapshots and the log following the earliest of these snapshots"), `RetainLengthPolicy`,
  `MatchingRecordingLogPolicy` (applies a policy to the Consensus Module's log recording) and
  `RetainMaxOfPolicy`; it retains everything until `recording.log` is available, supports dry runs and backs
  up segment files before deleting. Binaries come from Adaptive's Artifactory, i.e. it requires an Aeron
  Premium licence and is not usable in an Apache-2.0 distribution.
  Source: <https://aeron.io/premium-docs/aeron-data-retention-regulator/drr-overview.html>.
- **Open-source documentation** describes Archive purging ("deletion of data by segment") and truncation in
  general, with the constraint that "the new start position specified during a purge must be the same as
  the start of a segment"; it gives no cluster-specific procedure.
  Source: <https://aeron.io/docs/aeron-archive/purging-and-truncation/>.
- **Aeron changelog**: 1.47.0 made `purgeSegments` / `deleteDetachedSegments` delete only the newly purged
  range and deletes segment files asynchronously so large purges do not stall the Archive conductor.
  Source: <https://github.com/aeron-io/aeron/wiki/Change-Log>.
- No GitHub issue or discussion was found in which the Aeron maintainers recommend a specific open-source
  procedure for purging the cluster log. Other open-source projects built on Aeron implement exactly the
  pattern below (each member purges its own log below an older snapshot with `purgeSegments`).

## Decision
A `LogPurger` in the cluster-node launcher (Phase 3), run on every member independently after each
snapshot: purge the local log recording below
`min(second-latest snapshot position, slowest required sink checkpoint, slowest follower position)`,
rounded down to the archive segment boundary. Keeping the second-latest snapshot gives one snapshot of
slack if the latest is corrupt. This mirrors the Data Retention Regulator's `RetainEnoughDataForRecoveryPolicy`
(N = 2) and adds what only radiusward knows: the export checkpoints. Operators with an Aeron Premium licence
may run the regulator instead, as long as its policy also retains data above the slowest export checkpoint.

## Implementation (Phase 3)
- `LogPurger` on a scheduler of every member's own, with its reports (`log.purge.interval`, default 1 min; `log.purge.dry.run`), purging in
  whole archive segments (`archive.segment.length`, default 128 MiB — fixed per recording when it is created).
- "Slowest follower" is replicated: every member reports its own log position (`MemberLogPosition`); all members
  derive the same floor, and a member that stops reporting holds it, so its log is never purged out from under
  it. Snapshot recordings older than the second-latest snapshot are deleted too.
- Tested: `LogPurgeIT` (purge, catch-up of a member that missed a purge), `PurgeIT` (disk bounded under steady load
  with PostgreSQL attached). Metrics `radiusward_log_start_bytes`, `radiusward_log_purge_floor_bytes`.

## Consequences
- Phase 1–2: the log grows without bound (~15 GB/h/node at worst-case load); local dev clears `.local/`.
- Phase 3 adds export checkpoints, then purging, with tests for restart and member catch-up after purge.

## Correction (2026-12-18): the bound for a lagging sink is its snapshot, not its checkpoint
The log was purged below `min(second-latest snapshot, slowest required sink checkpoint, slowest member)`, and every
snapshot recording older than the second-latest was deleted. But an exporter that takes a sink over (a restart, the
lease moving) does not start at the checkpoint: it loads the latest snapshot at or below it and reads the log from
that snapshot on (ADR 0017). With a required sink more than two snapshots behind, that snapshot had been deleted and
the log between it and the checkpoint purged; the new owner could not start and only a resync got the sink going.

- The sink's bound is now **the latest snapshot at or below its checkpoint**: that snapshot recording and the log from
  it are kept, as are all later ones. With no snapshot at or below the checkpoint the exporter reads from the log's
  start, so nothing is purged. The members' bounds are unchanged. `LogPurger.bounds` decides it; `LogPurgerTest`
  covers a sink far behind, one behind every snapshot, a checkpoint exactly at a snapshot and a slow member.
- Disk use for a sink that is far behind grows by up to one snapshot interval of log and the snapshots since; the lag
  policy (`maxLag`, block or detach) still limits how far a required sink may fall.
- `LogPurgeIT` shows the two facts this rests on: after a purge the recording log still lists the first snapshot,
  and the archive refuses its recording (`ArchiveException`), so an exporter that picked it could not start.

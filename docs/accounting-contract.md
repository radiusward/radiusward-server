# Accounting contract

What a NAS — and the operator — can rely on when radiusward answers, or does not answer, an
Accounting-Request. Applies from Phase 1; Phase 0 provides the codec that implements the wire side.

## The guarantee

> When radiusward sends an **Accounting-Response**, the accounting record has been appended to the
> replicated log and **fsynced on a majority of cluster nodes** (2 of 3), under the configured
> persistence policy (`aeron.archive.file.sync.level=2`). It survives the loss of any single node,
> including power loss of that node.

The response is sent only after the cluster reports `AccountingCommitted` for the request. It is
**not** sent after a local queue hand-off, after an Aeron `offer()` succeeded, or after a single node
received the command.

The acknowledgment means "recoverable from the cluster". It does **not** mean "written to the billing
database": sinks are fed asynchronously from the committed log (Phase 3). An operator who needs
database completion before the ACK would need a different contract; it is not offered.

## When there is no response

RADIUS has no Accounting-Reject. radiusward stays **silent** and the NAS retransmits when:

- the packet is malformed, the source is not a configured NAS, or an authenticator does not verify
  (silently discarded, RFC 2865 §3 / RFC 2866 §4.1);
- a RADIUS server queue is full (bounded admission control);
- no cluster majority is reachable, or a leader election is in progress;
- storage synchronisation fails;
- a sink marked `required: true` has exceeded its `maxLag` (`onMaxLag: block`).

Silence never means the record was lost *after* an ACK. It means the NAS still owns the record and
must retry or buffer it, which NAS devices do.

## Duplicates and retries

A missing response does not tell the NAS whether the original was committed, so retries are normal —
also after a leader failover and through a different RADIUS server.

| Layer | Recognises | Key |
|---|---|---|
| RADIUS server response cache (RFC 5080 §2.2.2) | identical retransmits arriving at the same RADIUS server | source IP:port, Identifier, Request Authenticator |
| Cluster dedup | the same accounting event however it arrives | logical event key per NAS and session (below) |

A duplicate is answered with an Accounting-Response — the original outcome — and is **not** applied
or exported a second time.

**Logical event key** (the same for every vendor, `EventKeys`, ADR 0003): NAS identity (the entry, plus the device behind it
when the entry sets `identity`, [ADR 0019](adr/0019-nas-device-identity.md)), `Acct-Session-Id`,
`Acct-Status-Type`, and `Acct-Session-Time` or `Event-Timestamp`. It deliberately **excludes**
`Acct-Delay-Time` (changes on every retransmit, which also changes the authenticator) and the RADIUS
Identifier (8 bits, reused). Interim updates are deduplicated per session: an interim that is not newer
than the last applied one is a duplicate. A duplicate Interim still counts as the session seen (state version 12):
a NAS that sends neither `Acct-Session-Time` nor `Event-Timestamp` reports an idle session with the same counters
every time, and that session must not idle out while it is reported.

**Start lost or out of order.** An Interim (or Stop) whose Start never arrived creates the session from its own
values. A Start that arrives after its session's Interim is answered with an Accounting-Response and merged: the
session keeps its progress, and the Start's Event-Timestamp becomes the session's start time. After the session's
Stop, a late Start is acknowledged and recorded as stale; it does not reopen the session. The same holds for an
Interim after the Stop — also after the stopped session has been forgotten (`service.tombstone`): an Interim for an
unknown session whose Event-Timestamp is older than that window is acknowledged and recorded as stale instead of
creating the session ([ADR 0012](adr/0012-session-store-dedup.md)).

Dedup state is part of the snapshots and survives restarts. Retention: per-session state lives as long
as the session (plus a Stop tombstone window); the exact-key window for events without a monotonic
field is bounded (default 15 minutes, configurable). A retransmit older than that window can be applied
twice; downstream sinks are idempotent by `event_id` as a second line of defence.

From state version 6 the cluster also keeps each session's User-Name and Calling-Station-Id (as keys) to count the
devices a user has online for `Simultaneous-Use`; an Accounting-Start ends the place reserved for its device at
authentication ([ADR 0023](adr/0023-simultaneous-use.md)). Acknowledgements do not change.

## Response content

- Code 5 (Accounting-Response), same Identifier as the request.
- All `Proxy-State` attributes of the request, in order (RFC 2865 §5.33).
- Response Authenticator = MD5(Code + Identifier + Length + Request Authenticator + Attributes + Secret).
- Optional Message-Authenticator (configurable per NAS).

Implemented by `AccountingResponses` in `radius-codec`.

## Export to databases (Phase 3)

Sinks are fed asynchronously from the committed log ([ADR 0017](adr/0017-exporter.md),
[ADR 0018](adr/0018-storage-model.md)):

- **What reaches a sink** is what the cluster applied: applied events (and stale or merged late Starts, flagged, in
  the history),
  and every session as the cluster holds it after each change — including sessions closed by Accounting-On/Off
  or the idle timeout. Duplicates and rejected events are never exported. A session closed by the idle timeout
  (lost Stop; `nas.<name>.idle.timeout`, default `service.idle.timeout`) ends at its last event or, from state
  version 12, its last Interim even without progress, not when it was noticed, so its duration is never inflated by
  the timeout. From state version 13 an operator can close an open session its NAS no longer has (`POST /coa/close`,
  [ADR 0082](adr/0082-closing-a-session-its-nas-no-longer-has.md)): closed as the idle timeout would, exported with
  close cause `operator`, ending at its last event.
- **Delivery** is at least once from the exporter's point of view and exactly once in the database: events are
  inserted only if absent (`event_id`), sessions updated only if newer (`projection_version`), and the sink's
  checkpoint is fenced by the exporter's lease epoch, so a replaced exporter cannot write.
- **Delay:** normally milliseconds to seconds. While a sink is down the log on disk is the buffer and ACKs
  continue; a `required` sink more than `maxLag` behind (default 4 h) stops new ACKs (`EXPORT_LAG`, the NAS
  retries) until it catches up; an optional sink is detached instead (the log is no longer held for it; a gap is
  repaired with `radiusward admin resync` while the log still holds the position).
- **Check it:** `radiusward admin verify-export` compares an acknowledgement log with the database and the cluster.

## Failure model

Tolerated without losing acknowledged records: one cluster node lost (crash, power loss, disk loss),
any number of RADIUS servers lost, network partitions that leave a majority connected, sink outages up to
`maxLag`.

Not tolerated: losing two of three nodes at once (no majority — the cluster stops ACKing; data on the
surviving node is intact but the cluster is unavailable until a majority returns). Beyond that, a continuous
backup outside the cluster (Aeron ClusterBackup) restores the cluster up to the backup's position
([ADR 0065](adr/0065-cluster-backup.md), [backup.md](operations/backup.md)).

## Verification

Each statement above maps to a test in [testing/failure-matrix.md](testing/failure-matrix.md). Durability
under power loss has to be verified on Linux (macOS `fsync` does not flush the drive cache).

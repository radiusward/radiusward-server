# ADR 0082: Closing a session its NAS no longer has

Status: Accepted (2026-12-22).

## Context

A session whose Accounting-Stop was lost stays open in the cluster until the idle timeout of its NAS entry
(`nas.<name>.idle.timeout`, default `service.idle.timeout`, often hours). Meanwhile it keeps the user's place under
`Simultaneous-Use` ([ADR 0023](0023-simultaneous-use.md): counted from the cluster's open sessions) and its pool
address ([ADR 0050](0050-ip-pools.md): an address is free only when no open session in `accounting_session` has it).
An operator who learns that the NAS no longer has the session — a Disconnect-Request answered with Error-Cause 503
(Session-Context-Not-Found), or a NAS that is gone — could only wait, and so could the user.

## Decision

- A log command **`SessionClose`** (`correlationId`, `sessionKeyHi`/`sessionKeyLo`; schema version 12) closes one open
  session, answered after the commit with **`SessionCloseResult`** (`CLOSED` \| `NOT_OPEN` \| `UNSUPPORTED`).
- The state machine closes it **as the idle timeout does**: the session is removed (its counts and slot freed, no
  tombstone) and the exporter told through the session listener with a new cause, `CAUSE_OPERATOR`. It is a rule
  change, so **state version 13** ([ADR 0005](0005-log-determinism-versioning.md)): before every member runs it the
  answer is `UNSUPPORTED` and nothing changes. A log command applied at the same position on every member, so the
  state stays the same everywhere; the close enters the digest. It is not counted as an idle timeout (`expired`).
- The export marks it **`CloseCause.OPERATOR`**: `close_cause` 4 in PostgreSQL, `"operator"` in the JSON of the file and
  Kafka sinks. The session ends at its last event, as for a lost Stop, so its duration is not inflated by the wait.
- **`POST /coa/close?session-key=<uuid>`** on the management port, with `coa.api.token` or a virtual server's own token
  (which reaches only its sessions, as for Disconnect): 200 `{"result":"closed"}`; 404 when no open session has the
  key; 409 before state version 13 is active; nothing is sent to the NAS. Each close is logged.

## Consequences

- The user's `Simultaneous-Use` place is free at once; the pool address once the closure is exported (normally
  within a second).
- Closing a session the NAS still has frees its address while the device uses it: a pool may hand the address to
  another device until the session comes back. It comes back with the NAS's next Interim, as after an idle timeout,
  when that Interim's Event-Timestamp is newer than the tombstone window (`service.tombstone`), as a live NAS's is.
  The console therefore offers the close only after a Disconnect answered Session-Context-Not-Found or went
  unanswered, and says so.
- Sinks need no change: they store the cause they are given. A sink that maps causes by name learns a fourth one.

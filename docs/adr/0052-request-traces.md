# ADR 0052: Per-request debug traces

Status: Accepted (2026-11-10). Phase 5, work package 5.28 ([plans/phase-5-auth.md](../plans/phase-5-auth.md)).

## Context
"Why was this user rejected?" was answered by counters and once-per-cause warnings, never per request: per-packet log
lines are forbidden on the packet path, and a log level for everything would flood the log of a busy RADIUS server. Other
servers offer a debug mode for one user or NAS. Operators need the same without a restart.

## Decision
- **Conditions** select Access-Requests: a user name, a NAS entry or a Calling-Station-Id (compared without
  separators and case). Configured ones (`trace.users`, `trace.nas`, `trace.stations`) stay; temporary ones come from
  `POST /trace?user=…|nas=…|station=…&for=10m` on the management port (`trace.api.token`, at most 24 h, default
  15 min); `GET /trace` lists them, `DELETE /trace` drops the temporary ones.
- A matching request is logged once, when decided, to the logger `io.radiusward.trace` (INFO whatever
  `radiusward.log.level` is): its attributes by name, the steps the handler took (store, groups that apply or not,
  Auth-Type, Simultaneous-Use, Expiration, Login-Time, counters, the Session-Timeout cap, pools, rules) and the
  reply's attributes; a reject without a recorded cause says "credentials or method rejected".
- **Secrets are never written**: passwords, CHAP and MS-CHAP values, EAP payloads, MPPE and other keys, the
  Message-Authenticator and every attribute the dictionary encrypts appear as their length.
- Tracing happens on the access workers. Without conditions a request costs one volatile read; Accounting-Requests
  and the packet path are not traced.

## Consequences
- A trace shows the outer request; EAP conversations produce one trace per round.
- The token protects the API like the CoA API's ([ADR 0036](0036-coa-and-session-identity.md)); without it only configured
  conditions exist.
- Accounting is followed with `radclient decode` and `admin state` instead.

## Amendment (2026-12-23): traces kept where they are read

A trace was one line in the log of the server that took the request, which a person must find on that server and
which a tool reading the database cannot see. With the authentication log in a database (`auth.log.sql.url`, [ADR 0058](0058-authentication-log.md)):

- Each trace is also written there, to `auth_trace` (`auth.log.sql.trace.table`): when, which server, the virtual
  server, the condition's id, user, Calling-Station-Id, NAS entry, the decision, the time it took (µs), the request's and
  reply's attributes (secrets as their length, as before) and the steps as JSON `[{"stage", "text"}]`, a stage being
  `request`, `store`, `group`, `check`, `pool`, `eap`, `decision` or `reply`. The log line is unchanged.
- The authentication log's writer thread writes them from a queue of their own (1,000; full: dropped and counted, never
  waited for) and removes those older than `trace.retention` (7 days) once an hour: a trace is for troubleshooting now.
- A condition from the API has an `id`, and who asked for it and why when they said (`by`, `reason`); `DELETE
  /trace/<id>` stops one. Each still ends by itself when its time is up (15 minutes unless asked, at most 24 h).
- At most `trace.max.per.second` (50) traces a second per server: a condition that matches a busy NAS entry traces a
  sample rather than every request; `GET /trace` says how many were left out.
- Without a database, traces stay in the log only.


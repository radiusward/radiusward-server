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
  `request`, `store`, `group`, `check`, `pool`, `rule`, `tacacs`, `tls`, `tunnel`, `eap`, `decision` or `reply`, given
  by the code that adds the step (not read from how its text begins). The log line is unchanged.
- The authentication log's writer thread writes them from a queue of their own (1,000; full: dropped and counted, never
  waited for) and removes those older than `trace.retention` (7 days) once an hour: a trace is for troubleshooting now.
- A condition from the API has an `id`, and who asked for it and why when they said (`by`, `reason`); `DELETE
  /trace/<id>` stops one. Each still ends by itself when its time is up (15 minutes unless asked, at most 24 h).
- At most `trace.max.per.second` (50) traces a second per server: a condition that matches a busy NAS entry traces a
  sample rather than every request; `GET /trace` says how many were left out.
- Without a database, traces stay in the log only.

## Amendment (2026-12-23): an EAP login read as one

An EAP login is many Access-Requests, one per round, and its trace was as many unrelated entries; the TLS handshake,
where most failed logins end, said nothing beyond "EAP method failed".

- **Rounds together.** A conversation gets an id at its first traced round; each traced round keeps it and its round
  number (`auth_trace.conversation`, `round`), so the rounds of one login are read in order. A traced conversation
  its device gives up gets one more row, `abandoned`, saying where it stopped (in the handshake, inside the tunnel as
  whom), as the authentication log says it.
- **EAP:** the identity, the method offered, a Nak and what the device asked for, each round's request, the method's
  success "in N rounds" or why it failed (a State unknown or used, too many rounds, a response of another method).
- **TLS** (stage `tls`): the version and cipher and whether the session was resumed; the certificate this server sent
  (subject, issuer, last day, days left); for EAP-TLS and a method that asks for one, the client's certificate and
  how its revocation is checked; a failed handshake with the JDK's reason (the alert, or why the client's
  certificate path was refused).
- **Tunnel** (stage `tunnel`): the tunnel up with the inner identity, and the inner method's result (MS-CHAPv2,
  MS-CHAP, CHAP or a password: right, wrong, or not checked because a store was unavailable).
- As before, nothing is kept or allocated for a request that is not traced, and keys, the TLS secrets and the EAP
  payloads stay out: a round says how many bytes it sent, not what they were.

## Amendment (2026-12-23): TACACS+ traced too

A device administrator's TACACS+ logins and command authorizations (ADR 0070) are traced by the same conditions:
`trace.users` and `POST /trace?user=` by the user, `trace.nas` by the device's NAS entry, `trace.stations` by its
remote address. A trace keeps `protocol` `tacacs` (`auth_trace.protocol`, `radius` otherwise).

- **A login** is decided by the identity stores as an Access-Request, so its trace is that request's: the store, the
  password check, a one-time code asked and checked. It says it is a TACACS+ login and shows no RADIUS reply
  attributes, which a TACACS+ device never receives.
- **An authorization** (a shell's start or a command) is traced where the rules decide it: what was asked (the command
  line, service and privilege, from where), the user's groups, the rule's line that matched, and the command set and
  pattern that permitted or denied it, or that no rule matched; a store that cannot answer is traced as the ERROR the
  device gets. It is the same explanation `POST /tacacs/check` gives for a dry run, here for the real request.

## Amendment (2026-12-25): traces that cannot fail or fill the server

A review found ways a kept trace could hurt: one NUL in a value (a User-Name with `\0`) failed the whole batch in
PostgreSQL, which takes neither in `text` nor in `jsonb`; a trace's size was unbounded while the queue counts rows;
traces finished just before the server stopped were never written, and those lost were counted nowhere; the cap
could leave out the middle rounds of a traced EAP conversation; a TACACS+ command line was kept with the secrets it
carries.

- **Kept values are storable and small.** A NUL becomes U+FFFD; a request's or reply's attributes and each step keep
  at most 4096 characters, a name 256, the steps together about 16 KB, saying what was cut. The log line keeps every
  step.
- **Written at the stop, and counted.** The writer writes the traces left after the last entries;
  `radiusward_server_trace_rows_total{result}` counts those `written` and `dropped` (queue full, database failing).
- **No gap in a traced conversation.** Past the cap, a request with a State is still traced, and kept only if it is a
  later round of a conversation traced from its start; any other is left out and counted (`capped`).
- **No secrets from TACACS+ commands.** The word after `secret`, `password`, `key`, `community`, `auth`, `priv` and
  the like (past an encryption type or algorithm) is kept as `<hidden>`; the rules still match the command as sent.
  What was asked is described only when a condition matches.

# ADR 0070: TACACS+ for device administration

Status: Accepted (2026-12-06), with decisions D1–D6 below; implemented (2026-12-11). Plan:
[plans/tacacs-plus.md](../plans/tacacs-plus.md); for operators: [tacacs.md](../tacacs.md).

## Context
Network teams run two AAA protocols. RADIUS lets users and devices onto the network; TACACS+ ([RFC 8907](https://www.rfc-editor.org/rfc/rfc8907))
governs **device administration**: who may log in to a router, switch or firewall, which commands they may run, and an
audit trail of what they did. Commercial AAA servers offer both; radiusward offers only RADIUS.

TACACS+ runs over TCP. It has three separate services, each a request and a reply: **authentication** (a START, then
REPLY/CONTINUE rounds for an interactive login; ASCII, PAP, CHAP, MS-CHAPv1/v2), **authorization** (per request, with
arguments such as `service=shell cmd=show cmd-arg=running-config`, answered with permit or deny and attributes such as
`priv-lvl`) and **accounting** (START, STOP and WATCHDOG records of sessions and commands, keyed by a `task_id`).
A connection may carry one session or many (single-connection mode). Plain TACACS+ (port 49) hides its body only with
an MD5-based pad keyed by a shared secret, which is weak by today's standards; [RFC 9887](https://www.rfc-editor.org/rfc/rfc9887)
(December 2025) runs TACACS+ over TLS 1.3 on port 300, without that obfuscation, with certificates as the primary
authentication.

Most of what TACACS+ needs exists already: a non-blocking TCP/TLS selector (RadSec and RADIUS over TCP, ADR 0034,
ADR 0045), identity stores and credential verifiers (ADR 0021, ADR 0025) with Active Directory over Netlogon, the
policy model of check and reply items and groups, accounting acknowledged only after a majority commit, and export to
sinks. The accounting part fits best: a command audit trail is exactly the data that must not be lost or altered.

## Decision
- **Where:** a TACACS+ agent in the RADIUS server process, built like `RadsecAgent`: one thread, a non-blocking
  selector, the JDK's `SSLEngine` per TLS connection, never blocking, a peer that does not read its replies
  disconnected, a malformed packet closing the connection. Authentication and authorization are decided on the
  existing worker threads; accounting goes to the cluster through the `ClusterClientAgent`.
- **Codec:** a zero-allocation codec for the TACACS+ header and the three services' bodies, with the obfuscation pad
  computed without allocating; status codes, not exceptions, for bad input (CONTRIBUTING's rules), and a fuzz test.
- **Devices:** the NAS registry, extended per entry with a TACACS+ key or a TLS identity (D6).
- **Authentication:** from the identity stores and verifiers RADIUS uses; PAP and the ASCII login (GETUSER, GETPASS,
  kept per session on its connection), CHAP and MS-CHAPv1/v2 as for RADIUS; the reject delay of ADR 0057. Like
  Access-Requests, it does not need the cluster and keeps working without a majority.
- **Authorization:** per request, from a rule model of device groups, command sets (patterns over `cmd` and
  `cmd-arg`), privilege levels and permit/deny (D2). Decided on the RADIUS server, without the cluster.
- **Accounting through the cluster:** a new command in the replicated log, answered with a REPLY only after the
  commit (the ACK boundary), deduplicated by device, `task_id` and record type, applied by a new state-machine rule
  behind a new state version (ADR 0005). Exported to sinks as a new record type, an addition to `export-api` (D5).
- **Security:** TACACS+ over TLS 1.3 (RFC 9887) with client certificates from the start; plain TACACS+ only when a
  device entry has a key, documented as for a management network (D3).
- **Tests:** a TACACS+ client in `radiusward-client` and a `tacacs` command in `radclient`; interop against an
  independent TACACS+ client in a test image; a fault-injection scenario that kills the leader under TACACS+
  accounting load; `HotPathAllocationIT` extended to the codec.

## Alternatives
- **A separate process or product:** a cleaner name, but a second deployment with its own identity stores, policy,
  cluster and backup; operators of both protocols would run two systems.
- **Authentication and accounting only, authorization later:** a smaller first step; network teams use command
  authorization widely, though, and without it TACACS+ adds little over RADIUS for device logins (D1).
- **Proxying TACACS+ to another server:** keeps radiusward out of the protocol, and gains none of its accounting
  guarantees.

## Consequences
- A second protocol in the RADIUS server process: a new listener, configuration (`tacacs.*`), metrics and dashboards.
- A new log command and state version, activated by the cluster once every member runs it.
- An addition to the public `export-api` and to the built-in sinks for the new record type.
- Documentation and the website gain a TACACS+ section; the project's name stays.

## Decisions (2026-12-06)
- **D1 Scope:** all three services — authentication, command authorization and accounting — in the first release.
- **D2 Authorization rules:** a rules file in the style of the users file, one format operators already know from
  radiusward.
- **D3 Transport:** TACACS+ over TLS 1.3 (RFC 9887) from the start; plain TACACS+ only for a device entry that has a
  key, opt-in, documented as for a management network.
- **D4 Priority:** TACACS+ next, before the generic JDBC sink; Maven Central (E7) whenever its prerequisites are in
  place, independently.
- **D5 Accounting records:** command and session records as events; a session view (who was logged in to which
  device when) may follow.
- **D6 Devices:** the existing NAS entries, extended with a TACACS+ key or a TLS identity.

## As built (T2–T5, 2026-12-10)
Choices made while building, within the decisions above; details in the [plan](../plans/tacacs-plus.md):
- **Authentication as Access-Requests.** The TACACS+ agent writes each login as an Access-Request, signed with the
  device's RADIUS secret, and the RADIUS server's own workers decide it. Every identity store and verifier, the check
  items, the reject delay, the authentication log, tracing and proxying therefore apply to TACACS+ unchanged, and a
  TACACS+ device must also be a NAS entry with a RADIUS secret (D6).
- **`enable`** is checked against the user `$enab<level>$`, the convention of TACACS+ servers: no new store format.
- **Not implemented:** change-password, since identity stores only look users up (a write operation per store would
  need an ADR of its own); and SENDAUTH, which RFC 8907 §10.5.3 says servers should not implement. Both are answered
  with FAIL (§5.4.2). An MS-CHAPv2 PASS carries no authenticator response, for which RFC 8907 has no place.
- **The header minor version is checked strictly** (§5.4.2: 1 for PAP, CHAP and MS-CHAP, 0 for ASCII); a mismatch is
  answered with ERROR, not accepted (decided again 2026-12-11, after the interop test found a client library that
  sends PAP with 0). The ERROR's server message and a rate-limited WARN naming the device say why, so the operator of
  a device that fails this way finds the reason without a packet capture.
- **The rules file (D2)** has device groups, command sets of permit and deny patterns over the whole command line, and
  rules naming users, store groups or everyone; the first match decides, none denies. It is decided on workers of its
  own, since a user's groups come from the identity stores; groups' check items, conditions on RADIUS requests, do
  not apply. It reloads with the configuration and when the file changes.
- **Restart:** the devices and the `tacacs.*` keys are read at start, as RadSec's clients are.
- **Accounting (T6)** is state version 10, not 9 as first planned (9 went to ADR 0072). A record is deduplicated in
  the cluster's existing exact-key window by a key the RADIUS server hashes from the device, the record type and the
  whole record, so it adds no replicated state and no snapshot chunk. Without a commit in time the device gets ERROR,
  never SUCCESS: the ACK boundary holds, and TACACS+ has an ERROR where RADIUS accounting has only silence. A
  required sink over its lag refuses TACACS+ records as it refuses RADIUS entries (ADR 0017).
- **Export (T7)**: a `TacacsRecord` list in `Batch`, the old constructor kept so sinks written before compile
  unchanged; exported in every storage mode, since the record is the only form the audit trail has; insert if absent
  by the record key (ADR 0018 addendum). PostgreSQL `tacacs_accounting`, file lines, Kafka `radiusward.tacacs`; the
  RADIUS sink forwards none of them.


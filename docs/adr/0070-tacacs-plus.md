# ADR 0070: TACACS+ for device administration

Status: Proposed (2026-12-06); decisions D1–D6 below are open. Plan: [plans/tacacs-plus.md](../plans/tacacs-plus.md).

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

## Decision (proposed)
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

## Open decisions
- **D1 Scope:** all three services in the first release (recommended), or authentication and accounting first.
- **D2 Authorization rules:** a rules file in the style of the users file (recommended: one format operators already
  know from radiusward), a format modelled on what network teams know from other TACACS+ servers, or SQL tables.
- **D3 Transport:** TLS 1.3 from the start, plain TACACS+ only per device and opt-in (recommended), or plain first.
- **D4 Priority:** before or after the generic JDBC sink (Phase 3b) and Maven Central (E7).
- **D5 Accounting records:** command and session records as events only (recommended for the start), or also a
  session view (who was logged in to which device when), like RADIUS sessions.
- **D6 Devices:** the existing NAS entries with a TACACS+ key or TLS identity (recommended: many devices speak both),
  or a separate device list.

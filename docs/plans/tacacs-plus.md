# Plan: TACACS+

Design: [ADR 0070](../adr/0070-tacacs-plus.md). Protocol: [RFC 8907](https://www.rfc-editor.org/rfc/rfc8907); over TLS 1.3:
[RFC 9887](https://www.rfc-editor.org/rfc/rfc9887).

Status: designed and decided (2026-12-06); the preparation P1 and P2 done, T2 (the codec), T3 (the agent), T4 (authentication), T5 (command authorization), T6 (accounting through the cluster) and T7 (the export, its load generator and check), T8 (embedded and JUnit) T9 (interop, fault injection, dashboards) and T10 (deployment and documentation) done: TACACS+ is complete, but for the website's pages. Decisions: all three services (D1), a users-file-style rules file
(D2), TLS 1.3 from the start with plain TACACS+ opt-in per device (D3), before the generic JDBC sink (D4), accounting
as events (D5), devices in the NAS registry (D6).

Each package is its own branch and pull request, with its tests and docs, merged when every test passes.

| | What | Status |
|---|---|---|
| P1 | RadSec benchmark: `radclient load --transport radsec\|tcp` (P1a ✅), the RadSec ladders and a reconnect storm in the benchmark harness (P1b ✅) | ✅ |
| P2 | TLS handshake tasks (certificate checks, OCSP) off the RadSec agent's selector thread | ✅ |
| P3 | several selector threads in the RadSec agent, if P1's numbers call for it | not now (below) |
| T1 | ADR 0070 and this plan | ✅ |
| T2 | the TACACS+ codec ([`tacacs-codec`](../../tacacs-codec/README.md)) | ✅ |
| T3 | the TACACS+ agent: TLS 1.3, plain opt-in, devices, connections | ✅ |
| T4 | authentication, and the TACACS+ client for tests | ✅ |
| T5 | command authorization: the rules file and its evaluation | ✅ |
| T6 | accounting through the cluster | ✅ |
| T7 | export of TACACS+ records to the sinks: T7a the export ✅, T7b the load generator and `verify-export` ✅ | ✅ |
| T8 | embedded radiusward and the JUnit extension | ✅ |
| T9 | interop, fault injection, dashboards: T9a interop ✅, T9b fault injection ✅, T9c dashboards ✅ | ✅ |
| T10 | deployment and documentation | ✅ (the website after this) |

## Preparation: RadSec performance (P1–P3)

The TACACS+ agent is built like the RadSec agent, which does all its work on one thread: the selector, TLS record
encryption, and the TLS handshake tasks, certificate checks and OCSP included. No benchmark measures RadSec yet, and a
slow OCSP responder stalls every RadSec, TCP and DTLS connection of a RADIUS server for its timeout. Both are settled
before T3, so the TACACS+ agent starts from a measured, non-blocking base.

- **P1 RadSec benchmark.** P1a: the load generator over long-lived TLS (RadSec) and plain TCP connections, with client
  certificates, and a step that reconnects every connection at once. P1b: RadSec in the benchmark harness and its
  Compose stack, ladders for accounting and access over RadSec, the reconnect storm (time until every connection
  carries requests again), the results on the published pages.
- **P2 Handshake tasks off the selector.** The `SSLEngine`'s delegated tasks run on a small pool; the selector carries
  on with every other connection and resumes the handshake when its task is done. A test with a deliberately slow OCSP
  responder shows the other connections unaffected.
- **P3 More selector threads,** spreading connections over several, if P1 shows one thread saturating below the
  cluster's ceiling or handshakes still piling up after P2. Not now (2026-12-06): on one shared 8-vCPU machine, with
  each RADIUS server limited to one CPU, RadSec accounting kept pace with UDP at every step up to 16,000/s
  (15,842/s answered, p99 30 ms, against 16,000/s and 9 ms) at about the same CPU, some 60 % of the server's core;
  neither reached its ceiling. The weekly benchmark's RadSec ladders and reconnect storm decide again: P3 returns if
  RadSec falls clearly below UDP or the storm's time grows with the number of connections.

## T2 The codec

- Flyweights over `DirectBuffer` for the 12-byte header (version, type, sequence number, flags, session id, length)
  and the bodies: authentication START, REPLY and CONTINUE; authorization REQUEST and RESPONSE; accounting REQUEST and
  REPLY, with their argument lists (`name=value` mandatory, `name*value` optional).
- The obfuscation pad of plain TACACS+ (MD5 over session id, key, version, sequence number and the previous block),
  applied in place without allocating; skipped for TLS (RFC 9887).
- Checks that return status codes, never throw: version, sequence numbers (odd from the client), lengths against the
  buffer and a configured maximum, argument counts and lengths.
- Encoders for the server's replies.
- Tests: every packet type against RFC 8907's layouts, the pad against known vectors, a jqwik fuzz test, a JMH
  benchmark, and `HotPathAllocationIT` extended to the decoder.

Done: the module `tacacs-codec`. The pad is checked against a vector computed independently and against a plain
reading of §4.5 at every block boundary; the allocation test (`TacacsAllocationIT`, the codec's own, beside the RADIUS
codec's `HotPathAllocationIT`) reveals, decodes, encodes and hides a million rounds of all three services. On an Apple
M4 Pro core, JDK 25 (`TacacsCodecBenchmark`): a command authorization decoded with its arguments in about 17 ns; a whole plain
TACACS+ round (reveal, decode, reply, hide) in about 670 ns, nearly all of it MD5.

## T3 The agent

- `TacacsAgent` in the RADIUS server, built like `RadsecAgent`: one thread, a non-blocking selector, the JDK's
  `SSLEngine`.
- Listeners: TLS 1.3 on port 300 with client certificates required, the certificate matched to a NAS entry; plain
  TACACS+ on port 49 only when a NAS entry has a TACACS+ key (D3, D6).
- NAS entries gain `tacacs.key` or `tacacs.tls.identity`; the device is known from its address and certificate, as for
  RadSec.
- Connections: a table of sessions per connection, single-connection mode when both sides ask for it, sequence numbers
  tracked per session, idle and session timeouts, limits per device and in total.
- Never blocks: full rings drop the request, a peer that does not read its replies is disconnected, a malformed packet
  closes the connection.
- Configuration `tacacs.*` (documented in `docs/configuration.md`); metrics `radiusward_tacacs_*` (connections,
  requests by service and result, drops).
- Tests: the agent against a raw TLS and plain test client, connection limits, timeouts, malformed packets.

Done: `TacacsAgent` with `TacacsConnection` and `TacacsConfig` in the RADIUS server. As built:
- Keys: `nas.<name>.tacacs = true` lets a device connect over TLS, `nas.<name>.tacacs.identity` names its certificate
  (alone, without an address, as for RadSec), `nas.<name>.tacacs.key` lets it use plain TACACS+; each listener opens
  only when a device uses it. The server's certificate, CAs, revocation and reload are `tacacs.tls.*`, TLS 1.3 only.
- Every packet is checked whole: header, the obfuscation flag against the transport (set over TLS, never over plain
  TCP), the body revealed with the device's key and checked against its layout; a malformed one closes the connection.
  Until T4–T6 every request is answered with its service's ERROR status, which ends its session.
- The table of sessions per connection moved to T4: no session lives past its first packet before authentication
  asks for a password, so T3 checks that every packet starts a session (sequence number 1) and answers anything else
  with ERROR.
- Single-connection mode, connections limited in total and per device, handshake and idle timeouts, metrics
  `radiusward_server_tacacs_*`. `ServerAllocationIT` covers the plain TACACS+ path: no allocation per request.
- Ports 300 and 49 are privileged: granting `CAP_NET_BIND_SERVICE` in the image, the chart and the systemd unit is
  part of T10.
- After 0.5.0 the agent was split along its three services, behaviour unchanged: `TacacsAgent` keeps the sockets, the
  connections, their sessions and the replies no service gives (out of sequence, a service not available); the
  authentication dialogue and the workers' answers are `TacacsLogins`, the records to the cluster, their pending slots
  and the new-leader resubmission `TacacsAccounting`; authorization, a hand-over to the `TacacsAuthorizer` workers,
  stays in the agent. `TacacsAuthorizer` and `AccessWorker` share `SlotWorker`, the poll–decide–hand-back loop over a
  slot table, and `TacacsConnection` and `StreamConnection` share `StreamPeer.read`. `TacacsAccountingTest` drives the
  agent with the test as the cluster for the refusals a device gets (no cluster, every pending slot taken, a record too
  long, every session slot taken) and the records sent again to a new leader.
- Later (virtual server review, step 8) the packet side moved to `TacacsDispatcher`, behaviour unchanged:
  `TacacsAgent` keeps the listeners, accepting, the TLS handshake and binding a device, the connection slots,
  housekeeping and closing; `TacacsDispatcher` checks each packet (header, obfuscation, single-connection mode,
  sequence), routes it to its session or service, hands authorization requests to the workers and their decisions back,
  answers ERROR, ends sessions and their timeouts. `TacacsLogins` and `TacacsAccounting` call the dispatcher.

## T4 Authentication

- PAP, CHAP, MS-CHAPv1 and MS-CHAPv2, from the identity stores and credential verifiers RADIUS uses (Active Directory
  over Netlogon included), with the MS-CHAP code of `radiusward-eap`.
- The interactive ASCII login: GETUSER and GETPASS prompts, CONTINUE rounds, abort, kept per session on its connection.
- The table of sessions per connection (moved from T3): sequence numbers tracked per session, a limit per connection,
  a session timeout, requests in flight to the workers answered on the connection and generation they came from.
- `enable` (the privilege-raising login) against its own credential.
- The check items that apply (expiry, login times), the reject delay of ADR 0057, entries in the authentication log
  (ADR 0058).
- `TacacsClient` in `radiusward-client`: every method, TLS and plain; `radclient tacacs login|author|acct`.
- Tests: each method against the stores, wrong passwords and delays, the ASCII flow step by step.

Done. As built:
- A login is decided like an Access-Request: `TacacsAccessRequests` writes it as one (User-Name with User-Password,
  CHAP-Password and CHAP-Challenge, or the MS-CHAP attributes from RFC 8907 §5.4.2's data; NAS-Port-Id,
  Calling-Station-Id; Service-Type), signed with the device's RADIUS secret, and `TacacsLink` carries it to the
  `AuthAgent`, which decides it like one from RadSec. So every store and verifier, the check items, the reject delay,
  the authentication log, tracing and proxying apply unchanged; Access-Accept is PASS, anything else FAIL.
- `enable` is checked against the user `$enab<level>$`, the convention of TACACS+ servers, so no new store format.
- Change-password and SENDAUTH are answered with FAIL (RFC 8907 §5.4.2); an abort ends the session unanswered (the
  RFC leaves it open); a session reaching sequence number 255 ends (§4.1).
- Out of scope, decided 2026-12-10: SENDAUTH, which RFC 8907 §10.5.3 says servers should not implement (it hands
  stored credentials to devices); and change-password, since identity stores only look users up and passwords are
  changed where they are kept (the directory, the database). Adding it would mean a write operation per store
  (LDAP/Active Directory first, with the user's old password) and an ADR of its own.
- `TacacsSessions`: the table moved from T3, with `tacacs.sessions.per.connection`, `tacacs.session.timeout` (a user
  who stops typing) and `tacacs.auth.timeout` (the workers not answering: ERROR); a route names the connection, the
  session and their generations, so a late answer is never taken for the next session.
- `TacacsClient` in `radiusward-client` and `radclient tacacs login|author|acct`; `ServerAllocationIT` covers a whole
  PAP login through the agent without allocating.

## T5 Command authorization

- A rules file in the style of the users file (D2): device groups (by NAS entry or NAS group), user groups (from the
  identity stores' groups), command sets with patterns over `cmd` and `cmd-arg`, privilege levels, permit or deny, and
  the attributes a shell session gets (`priv-lvl`, `timeout`).
- Evaluation per request: mandatory and optional arguments as RFC 8907 defines them, first match wins, deny by
  default, the reason in the authorization log.
- Reload on `SIGHUP`, like the other configuration; a dry run (`radiusward admin tacacs-check`) that says which rule
  decides a given user, device and command.
- Tests: the rule format, the evaluation, property tests over generated rules.

Done. As built:
- `tacacs.rules`: `devices <name> <NAS entries>` (with `*`), `commands <name>` and indented `permit`/`deny` patterns
  (regular expressions over the whole command line, `cmd` and its `cmd-arg`s, a trailing `<cr>` left out), and rules:
  users (names, `group:<name>`, `*`) then `devices=`, `commands=` (a set, `all`, `none` by default), `priv-lvl=`,
  `timeout=`, `idletime=`, or `deny`. First match wins, none denies; a mistake is reported with its line.
- A shell's start gets PASS_ADD with the rule's `priv-lvl`, `timeout` and `idletime`; a command PASS_ADD or FAIL by
  the command set; services other than `shell` are denied.
- Decided on workers of their own (`tacacs.authorization.workers`, `.pending`), since the user's groups come from the
  identity stores (SQL, LDAP and AD groups; the first store that knows the user) and a directory may take its time;
  the agent copies the request into a slot and sends the worker's RESPONSE, allocating nothing (`ServerAllocationIT`).
  A store that cannot answer, or a decision later than `tacacs.auth.timeout`, gets ERROR. Groups' check items do not
  apply (they are conditions on RADIUS requests); the users file has no groups, so its users are named in rules.
- Reload: with the rest of the configuration on `SIGHUP` or `POST /reload` (ADR 0054), where a file that does not parse
  fails the reload and changes nothing; and, like `auth.rules` (ADR 0051), when the file changes, checked every
  `tacacs.rules.reload.interval`, where a broken change keeps the rules in use. Decisions go to the authentication log
  (ADR 0058).
- `radiusward admin tacacs-check`: the dry run, offline, with the user's groups given.

## T6 Accounting through the cluster

- A new command in the replicated log (SBE): the device, `task_id`, START/STOP/WATCHDOG, user, port, remote address,
  time and the arguments.
- Applied by a new state-machine rule behind state version 10 (`atLeast(10)`, ADR 0005; 9 went to ADR 0072),
  activated once every member runs it: deduplicated by device, `task_id` and record type, kept as events (D5), the duplicate keys purged like the
  RADIUS exact keys.
- The REPLY goes out only after the commit; without a majority the request stays unanswered (the ACK boundary).
- Tests: the state machine, determinism (`DeterminismRulesTest`), retransmissions after a reconnect, an e2e test
  across a leader failover.

Done. As built:
- `TacacsAccounting` (id 32) and `TacacsAccountingResult` (id 33), schema version 9. The record key is the RADIUS
  server's hash of the revealed body (record type, user, port, remote address, arguments) told apart by the device and
  from RADIUS's exact keys; the session id is left out, since a device sends a record again in a new session.
- No new replicated state: the key goes into the exact-key window RADIUS uses for events without a session (15
  minutes, in the snapshots already), the record counts with the applied and duplicate events, and its change goes
  into the digest. Before state version 10 nothing changes, not even the sweep timer, so a member without the message
  stays identical; the exporter's replica claims the timer the same way and skips the command (its `LogApplier` result
  is negative): exporting it is T7. Like a RADIUS accounting entry, a record is refused (`EXPORT_LAG`) while a required
  sink is over its lag, decided in version 10 so that T7 needs no new state version for it; the exporter's
  checkpoints move past TACACS+ records it skips, so they make no lag of their own.
- The RADIUS server: `TacacsClusterLink`, rings of their own between the TACACS+ agent and the cluster client (the
  accounting ring has one producer); the correlation id is the session's route; `TacacsAccountingPending` keeps each
  command for a new leader and frees it when the session ends. Without a commit within `tacacs.auth.timeout` the
  device gets ERROR (never SUCCESS), so it sends the record again; a resend after a commit is a duplicate.
- Tests: `TacacsAccountingTest` (the rule, the gate, a snapshot, two members on one log), `TacacsAccountingIT` (three
  members: commit, duplicates across sessions and RADIUS servers, a WATCHDOG, a leader failover, the gate),
  `ClusterClientAgentTest`, and `ServerAllocationIT` for the agent's part.

## T7 Export

- `export-api`: a TACACS+ record and its list in `Batch`, with the existing constructor kept so current sinks compile
  unchanged; `ExportJson` gets its JSON record.
- The PostgreSQL sink: a `tacacs_accounting` table (a new migration); the file sink: `{"type":"tacacs",…}` lines; the
  Kafka sink: a `radiusward.tacacs` topic.
- `verify-export` for TACACS+ records against an acknowledgement log (`radclient tacacs load --ack-log`).
- Tests: each sink's insert-if-absent for the new records, as the sink guide asks.

T7a done (2026-12-10). As built:
- `export-api`: `TacacsRecord` (its record key as `eventId`, position, commit time, device, server, flags with the record
  type `start`/`stop`/`watchdog`/`update`, user, port, remote address, privilege and method, the arguments in order)
  and a `tacacs()` list in `Batch`; the 7-argument constructor stays, so sinks written before compile unchanged.
  `ExportJson.tacacs` renders `{"type":"tacacs",…}`; the golden file gained the line, the others unchanged.
- Exported in **every** storage mode (decided 2026-12-10): the record is the only form the TACACS+ audit trail has.
  The exporter's replica hands each committed record to the batch builder; duplicates and refused ones are not.
- PostgreSQL `tacacs_accounting` (migration V5): unpartitioned, the record key as primary key, so a record sent again
  even long after is stored once; `task_id`, `service`, `cmd` and every argument (`text[]`); `tacacs.retention`
  (`90d`) deletes in batches; a record the database refuses goes to `quarantine`, whose text now drops NUL bytes the
  database's message may quote (it failed on them, for events too). File sink lines; Kafka `radiusward.tacacs`, keyed
  by device and `task_id`, header `radiusward-type: tacacs`. The RADIUS sink forwards none of them.
- `TacacsAccountingIT` exports through a file sink in sessions-only mode: start, watchdog and stop arrive, the
  duplicates do not.

T7b done (2026-12-10). As built:
- `radclient tacacs load` (`TacacsLoad`, public for the tests like `LoadGenerator`): tasks of a START, `--watchdogs`
  WATCHDOGs and a STOP, each with its own `task_id` (`--task-prefix`), over `--connections` connections at `--rate`
  records per second. A record answered ERROR or not at all is sent again unchanged, as a device does (a new
  connection after a timeout), up to `--retries`; the same bytes, so the same record key. Every attempt goes to the
  ack log (`task_id,index,record,acked,attempt,latency_ms`); exit 1 when a record was never acknowledged.
- `admin verify-export --tacacs-ack-log` (`TacacsExportVerifier`), against `--jdbc-url` (`tacacs_accounting`) or a
  sink read back through its plug-in (`--config … --sink …`): per task and record type, the export holds at least the
  acknowledged records and at most the ones sent. Fewer is a lost record, more one stored twice; a record sent but
  never acknowledged may be there or not, since the cluster can commit it after the device gave up. No `--members`:
  the cluster keeps record keys only for the exact-key window.
- `export-api`: `ExportedSessions.tacacsRecords(device, task)`, a default method that says the store cannot. The Kafka
  sink's read-back reads the tacacs topic, one record per event id (a replay without transactions counts once), and
  reads each topic only when asked, so a TACACS+ check needs no sessions topic.
- Tests: `TacacsLoadTest` (a fake accounting server refusing and dropping), `TacacsExportVerifierTest`, the PostgreSQL
  and Kafka verifier tests, and `TacacsAccountingIT`: 100 tasks through the cluster with its leader stopped
  mid-load, every record acknowledged in the end and exported once.

## T8 Embedded radiusward and JUnit

- `EmbeddedRadiusward.builder().tacacs(...)`: the agent with a throwaway CA for TLS, users and rules in code.
- `@Radiusward(tacacs = …)` and a `TacacsClient` as a test parameter.
- Tests: a developer's login, command authorization and accounting from a JUnit test.

T8 done (2026-12-11). As built:
- `EmbeddedRadiusward.Builder`: `tacacs()` (plain TACACS+ and TACACS+ over TLS on free ports; every NAS entry may
  connect, plain with its RADIUS secret as the key, over TLS with any certificate of the throwaway CA, which now also
  signs for TACACS+), `tacacsRules(lines...)` (written to the directory as `tacacs.rules`; turns TACACS+ on) and
  `enablePassword(level, password)` (the user `$enab<level>$`).
- `EmbeddedRadiusward`: `tacacsPort()`, `tacacsTlsPort()`, `tacacsClient()`, `tacacsTlsClient(device)` (a client
  certificate of the CA and a TLS 1.3 context trusting only it), `tacacsAccounting()`, `awaitTacacsAccounting(n)`
  (from the embedded server's own sink). A restarted RADIUS server keeps its TACACS+ ports.
- `@Radiusward(tacacs, tacacsRules)` and a `TacacsClient` parameter: the device's plain client.
- Tests: `EmbeddedTacacsIT` (every login kind, enable, TLS, rules, accounting with a duplicate, a restart),
  `BuilderTest`, `RadiuswardExtensionIT`, and a TACACS+ test in `testing/embedded-consumer`, outside the build.

## T9 Interop, fault injection, dashboards

- An interop test against an independent TACACS+ client in a test image: authentication, authorization and accounting
  over TLS and plain.
- A fault-injection scenario: the leader killed under TACACS+ accounting load, every acknowledged record in the
  replicated state and the export.
- Dashboard panels and alert rules for the TACACS+ metrics, synced into the Helm chart.

Split into three pull requests (decided 2026-12-11): T9a interop, T9b fault injection, T9c dashboards.

T9a done (2026-12-11). As built:
- `testing/tacacs-client`, a test image with two independent clients: Ansible's `tacacs_plus` 2.6 (Python) for plain
  TACACS+, and a small program on `gotacacs` 0.5 (Go) for TACACS+ over TLS 1.3 and plain. Both print the answer's
  status and arguments. Published like the other test images (`images.txt`, `test-images.yml`, Dependabot).
- `TacacsInteropIT` in `testing/test-harness`: an embedded radiusward on every address with its throwaway CA, the
  device's certificate copied into the container. PAP, CHAP and ASCII logins, authorization by the rules (a shell with
  its `priv-lvl`, a permitted and a denied command), and START, STOP and WATCHDOG records committed by the cluster, a
  duplicate kept once.
- Found: `gotacacs` sends PAP with minor version 0, which RFC 8907 §5.4.2 forbids; radiusward answers ERROR as
  designed (T4), so the Go client logs in with ASCII and the test checks the ERROR.

T9b done (2026-12-11). As built:
- `TacacsFailoverIT` (`-Plinux`, nightly): the RADIUS servers with plain TACACS+ on port 49 (`Options.tacacs()`: the
  compose NAS entry gets a key from the environment), exporting to PostgreSQL. `radclient tacacs load` sends 3000 tasks
  (START, two WATCHDOGs, STOP) to each RADIUS server at 100 records/s; the leader is killed with SIGKILL after 30 s.
  Every record is acknowledged in the end and in `tacacs_accounting` exactly once (`verify-export --tacacs-ack-log`).
  The same runs sent again, each to the other RADIUS server, are all duplicates: `accounted` does not move,
  `accounting_duplicates` grows by every record, and the table keeps one row per record.
- `radclient tacacs load --start-time`: with `--task-prefix`, a run sent again unchanged.
- `ContainerCluster`: `Options.serverEnv` and `tacacs()`, `tacacsLoad`, `verifyTacacsExport`.
- In the CI run the devices needed no retries: the RADIUS servers resubmitted their pending records to the new leader
  within `tacacs.auth.timeout`. The device's resend after an ERROR is covered by a harness test instead (every
  build): `TacacsAccountingIT#recordsRefusedWithoutAMajorityAreSentAgainAndKeptOnce` stops two of three members for
  three times a 2 s timeout under load; refused records are sent again and every record is exported exactly once.
- Fixed with it: the harness tests waited for the load through its ack log, which is buffered and only complete at the
  end, so their faults came after the load. They wait on `TacacsLoad.acknowledgedSoFar()` now and assert that the
  load is still running when the fault comes.

T9c done (2026-12-11). As built:
- A sixth dashboard, **radiusward · TACACS+** (`radiusward-tacacs.json`, the shared variables and links):
  connections by transport and open connections, refused connections, broken packets, logins and those not decided
  (with stale replies), authorizations and the denied share, accounting records committed, duplicates and refused,
  the TACACS+ certificate's expiry and reloads. Every query checked against Prometheus.
- Four alert rules: `RadiuswardTacacsAccountingRefused` (critical: records not kept), `RadiuswardTacacsTimeouts`,
  `RadiuswardTacacsBrokenPackets` (a wrong key, the wrong transport or minor version) and
  `RadiuswardTacacsConnectionsRefused`; `promtool` checks them. The certificate is covered by
  `RadiuswardCertificateExpiring` (`use="tacacs"`) already.
- Synced into the Helm chart; `MonitoringConfigTest` requires every TACACS+ metric family on a dashboard.

## T10 Deployment and documentation

- The Helm chart (ports 300 and 49 per RADIUS server, `server.tacacs.*`), Compose (a TACACS+ example), the systemd
  units.
- `docs/tacacs.md` for operators: devices, TLS, the rules file, accounting, security of plain TACACS+.
- The README, the roadmap and the website's TACACS+ pages.

T10 done (2026-12-11), the website's pages to follow in their own repository. As built:
- Ports (decided 2026-12-11): unprivileged ones inside containers, the well-known ones outside. The Helm chart's
  containers listen on 3300 and 4949 and each RADIUS server's Service publishes 300 and 49; Compose publishes 49
  (server-a) and 1049 (server-b) to 4949; on bare metal a systemd drop-in grants `CAP_NET_BIND_SERVICE` only.
- Helm chart: `server.tacacs.*` (TLS Secret, ports, the rules in a ConfigMap of their own so a change is reloaded
  without a restart), NAS entries' `tacacs`, `tacacsIdentity`, `tacacsKey`/`tacacsKeyExistingSecret`, the network
  policy and the schema; `ci/all-on-values.yaml` renders it in CI (kubeconform).
- `compose.tacacs.yaml` with `config/tacacs.properties` and `config/tacacs.rules`: tried with a login, a refused
  login, a shell and a command permitted and refused, and a record that reached PostgreSQL.
- `deploy/systemd/radiusward-server.service.d/tacacs.conf`; `SystemdFailoverIT` installs it and logs in on port 49
  with Linux's limit of 1024 kept in the container, so only the capability opens it.
- `docs/tacacs.md` for operators; the README, the roadmap, CONTRIBUTING, the configuration reference and the
  Kubernetes, Docker and bare-metal guides; ADR 0070 marked implemented.

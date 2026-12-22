# ADR 0074: Virtual RADIUS servers, split by ports

Status: Accepted (2026-12-15); V1 to V6 and S1 to S4b done, reviewed 2026-12-16 and 2026-12-18. Builds on ADR 0054 (configuration reload), ADR 0036 (CoA and session identity),
ADR 0023 (Simultaneous-Use), ADR 0058 (authentication log) and ADR 0005 (state versions). Plan: V1–V6 below.

## Context
One radiusward cluster serves one set of NAS entries, identity stores, EAP methods and certificates, rules, pools and
realms. Operators who run several services on one cluster — staff 802.1X next to guest Wi‑Fi for a hotel, a marina
and a VPN, or one service per customer of a managed Wi‑Fi provider — want them apart: their own secrets and NAS
clients, their own stores and certificates, their own accounting, login log and traces, and a user name in one that
is not the same person in another. Today the only ways are a cluster per service (more members, more operations) or
per-NAS-entry options, which stop short: `auth.stores`, the reply vendors and the idle timeout are per entry, but
EAP, certificates, TOTP, rules, pools, realms, the authentication log, traces, the API token and the cluster's session
state are global.

Guest access points behind NAT make it harder: many APs share one public address and one catch-all entry, so the
source address cannot tell two customers apart. Attributes such as the SSID or Called-Station-Id could, but they are
read only after the packet is authenticated, and the shared secret has to be chosen before that.

Management tools and scripts should create and change these services while the servers run, so the configuration
must also live somewhere other than the properties file, written through an API that validates it once.

## Decision
- **A virtual server is a named RADIUS service on ports of its own; the port a request arrives on decides which one
  answers it.** Each has its own UDP authentication and accounting pair, and where it uses them its own RadSec, DTLS,
  TCP and TACACS+ (plain, TLS) ports, and optionally its own listening address. Within a virtual server, NAS entries
  work as today: by source address, by certificate, or one catch-all entry with the virtual server's shared secret
  behind NAT. A port belongs to one virtual server; using it twice is refused.
- **`default` is today's configuration.** The existing keys (`server.auth.port`, `server.listen.*`, `radsec.*`,
  `nas.*`, `auth.*` and so on) describe the virtual server `default`. A cluster that defines no other virtual server
  behaves exactly as before; nothing has to be migrated.
- **What belongs to a virtual server**: its ports and listening address; its NAS entries (`nas.<name>.virtual-server`,
  `default` when absent) and catch-all; identity stores in order and the methods it allows; EAP methods, the server
  certificate and the trusted client CAs for EAP-TLS, RadSec, DTLS and TACACS+ over TLS; TOTP; the reject delay;
  rules; IP pools; proxy realms; the scope of its API tokens. **What stays shared**: the cluster, the management port, the
  sinks (every record names its virtual server), metrics (labelled by virtual server), logging.
- **Isolated where it matters.** The cluster keys sessions, Simultaneous-Use and counters by virtual server and user,
  so "alice" in one is not "alice" in another, and a CoA or Disconnect by user reaches only the sessions of the
  virtual server it names. The authentication log, accounting records and traces carry the virtual server. Inside the
  cluster a virtual server is a small number assigned once and never reused, so events stay compact; sinks and logs
  show its name. (As built, V3: no number in the cluster; the RADIUS servers mix a hash of the name into the user
  keys.)
- **Two sources, one model.** A virtual server comes from the configuration file (`virtual-server.<name>.<key>`) or
  from the servers' configuration database. A name defined in both is refused. File-defined ones, `default` among
  them, are read-only through the API. The database row holds the same `key = value` pairs the file would, as one
  JSON object, read by the same parser and the same validation: one model, two places to write it.
  Names are lower-case letters, digits and `-`, at most 31 characters, and never change: they name Helm values,
  accounting columns and Kafka keys.
- **The configuration database** is PostgreSQL, set by `config.sql.url` / `.user` / `.password` on every RADIUS
  server; without it, only file-defined virtual servers exist. Tables, created and migrated by the servers with
  `SqlMigrations` as the sinks do: `virtual_server` (name, settings JSON, `version`, changed at and by),
  `virtual_server_secret` (the catch-all's shared secret and, during a rotation, the previous one with its end;
  sealed with AES-GCM under `config.secrets.key-file`, which only the RADIUS servers hold), `server_port_state`.
  NAS entries kept in a database, planned separately, would join this database: they do since
  [ADR 0075](0075-nas-entries-in-the-configuration-database.md).
- **Each RADIUS server applies a change by itself.** It checks the table's highest `version` every
  `config.sql.poll` (default 5 s), builds and validates the new model off the hot path and swaps it in as a reload
  does (ADR 0054); ports are opened and closed without a restart. A row that does not validate keeps the previous
  model for that virtual server, is logged once and is reported in its port state. A changed port does not move at
  once: the old one keeps answering, so NAS clients can be moved, until it is closed through the API.
- **Port state is written, not asked for.** Each server writes a row per port in `server_port_state` (server id,
  virtual server, transport, address and port, listening or the bind error, requests in the last minute, updated at)
  on every check, and reports the same in `/state`. A row older than three checks means the server stopped reporting.
  The API returns these rows with the virtual server, so a client needs neither the list of servers nor a route to
  each one.
- **"In the Service".** On Kubernetes the Helm chart lists the ports it exposes in `server.exposed.ports`; the servers
  report each port as exposed or not, so a port that listens but is missing from the Service shows up. Without the
  setting nothing is reported about it; no access to the Kubernetes API is needed.
- **An API on the management port** writes and reads them, with a bearer token `config.api.token` (at least 16
  characters, as `coa.api.token`; tokens scoped to a virtual server: V4c), JSON in and out:

  | Request | Answer |
  |---|---|
  | `GET /virtual-servers` | every virtual server: source (`file` or `database`), ports, port state, requests per second |
  | `GET /virtual-servers/{name}` | its settings without secrets, its `version`, port state per server |
  | `POST /virtual-servers` | creates one; a catch-all's shared secret is generated and returned in this answer only |
  | `PUT /virtual-servers/{name}` with `If-Match: <version>` | replaces its settings; `412` when someone changed it since |
  | `DELETE /virtual-servers/{name}` with `If-Match: <version>` | removes one from the database; `409` for a file-defined one, `412` when changed since |
  | `POST /virtual-servers/{name}/secret/rotate` with `{"overlap": "24h"}` | a new secret, returned once; the old one is accepted until the overlap ends |
  | `POST /virtual-servers/{name}/secret/end-overlap` | only the new secret from now on |
  | `POST /virtual-servers/{name}/ports/{port}/close` | closes a port kept open after a change |
  | `GET /virtual-servers/{name}/impact` | what deleting it stops: sessions, NAS clients and devices, ports |

  A refused change answers `422` with `[{"field", "message"}]`. Every change is logged with the token's name and the
  fields changed, never a secret. The same validation runs for the file at start and on reload.
- **Validation**: ports free and not used twice, from 1024 unless the server may bind lower ones (the image runs as
  an unprivileged user; its Service can still offer a low port on a higher container port, as the chart does for
  TACACS+ 49 → 4949, and `server.exposed.ports` lists the container ports); at least one transport; a catch-all over UDP needs its source ranges and never accepts `0.0.0.0/0` or `::/0` (over RadSec it
  may, since certificates decide); Message-Authenticator is always required on a catch-all; TLS transports need a
  server certificate and at least one trusted CA; an identity store backed by a portal belongs to one virtual server.

## Alternatives
- **Split by NAS address only** (per-entry options, as today): cannot separate customers behind one NAT address, and
  leaves EAP, certificates, rules and session state shared.
- **Split by an attribute** (SSID, Called-Station-Id, NAS-Identifier, realm): the shared secret must be chosen before
  the packet is authenticated, and these attributes are the NAS's to set; one customer could reach another's service.
- **A cluster per service**: complete isolation, but members, disks, backups and upgrades multiply with every
  customer, and small services pay for a whole cluster.
- **Clients writing the tables directly**: a validation in every client (a management UI, the admin CLI, scripts)
  besides the servers' own; the API keeps the rules in one place.
- **The configuration in the cluster's log**: replicated and ordered for free, but secrets would sit in the log,
  snapshots and backups, and every configuration change would become a state-machine concern (ADR 0005).
- **Asking each server for its ports, or Kubernetes for its Service**: needs a list of servers and a route to each,
  or cluster-wide API access; written rows and a list from the chart need neither.

## Review (2026-12-16)
A review of V1–V6 found and fixed: the proxy table not grown for a virtual server added by a reload; a socket plan
lost between two reloads; failed binds using up socket slots; moving back to a draining port; stores leaked by a
failed reload and by a removed virtual server; a removed virtual server's packets keyed as `default`'s; usage
counters, Expire-After, the `radius` sink and relayed CoA not kept apart by virtual server; a closure erasing the
virtual server in an export batch; stream connections re-assigned by a reload (then refused; closed and bound anew since S4); DTLS strangers allowed on
every socket; a failed stream bind waited on for seconds; `default`'s TACACS+ listeners opened for other virtual
servers' devices; the previous secret lost over plain TCP; and in the API: secrets shown, a delete that broke the
next start, overlapping rotations, tokens in rows, scoped closes, internals in errors, the API blocking `/health`, port
state staleness by each server's clock and a key without the address (migration V4). Later: a poll's read of the rows,
taken before a write through the API but applied after it, undid the write until the next poll (a deleted virtual
server back for up to `config.sql.poll`); each read now takes a ticket before it starts and an older one is dropped.

## Connection pools (2026-12-16)
The review found that every listener of a transport took slots of one pool: a flood of handshakes on one virtual
server's RadSec, DTLS or TACACS+ port, often one exposed to guests, could hold every slot for the handshake timeout
and lock `default`'s NAS devices out. Each virtual server with such listeners now has pools of its own
(`virtual-server.<name>.radsec.connections`, `.dtls.associations`, `.tacacs.connections`, 256 each by default, as
`default`'s): one array of slots per transport split into a range per virtual server, so routes, replies and CoA are
unchanged. A connection takes a slot of its listener's virtual server only. Pools were sized at start, as the
listeners they served, and a reload that resized one was refused, until S2 below.

Considered: caps on one shared pool, which protect `default` only while the caps add up to less than the pool, and
reserved slots, which sit idle. Pools of their own isolate every virtual server from every other however many there
are, at the price of a server's connections, and open files, being the sum of all pools.

## TACACS+ records and certificates (2026-12-17)
- **TACACS+ accounting names its virtual server**, as RADIUS events do since V4b: `TacacsAccounting` appends
  `virtualServer` (schema version 11, empty for `default`), which the cluster keeps for the export and never decides
  on, so no state version is needed. The record key stays the device's hash: a device belongs to one virtual server.
  `TacacsRecord.virtualServer`, PostgreSQL's `tacacs_accounting.virtual_server` (migration V7, `default` for older
  rows) and `"virtual_server"` in the JSON, left out for `default`.
  Rollout in any order: a cluster member of version 10 reads only the fixed record key, and an exporter of
  version 10 reads every field it knows unchanged and never reaches the appended one (`ProtocolRoundTripTest` and
  the server's `TacacsAccountingTest` read real records with the version 10 decoder, kept as a test schema); its
  records then name no virtual server until it is upgraded.
- **Certificates per virtual server** for RadSec and DTLS (`virtual-server.<name>.radsec.*`) and TACACS+ over TLS
  (`.tacacs.tls.*`). A virtual server with a certificate sets its key and CA too and takes nothing from `default`'s:
  its other TLS settings are its own at the built-in defaults, so no tenant trusts another's CA by accident. Each
  listener builds its engines from its virtual server's credentials; TLS sessions and tickets stay within them.
  Considered: inheriting `default`'s settings a virtual server leaves out, simpler to write but a shared CA by
  default. The files reload on their own; the settings changed with a restart, as the listeners, until S3 below. Certificate expiry
  and the reload counters report them by `use` (`radsec:<name>`, `tacacs:<name>`), `default`'s gaining
  `use="radsec"` and `use="tacacs"`.

## Stream listeners with a reload (2026-12-17)
RadSec, TCP, DTLS and TACACS+ listeners were set at start (V5b–V5d), so moving one meant a restart. They now follow
a reload in four steps, each on its own: **S1** ports, **S2** connection pools, **S3** certificates, **S4** the NAS
entries reached over them (their table is fixed at start; until S4 a new virtual server's stream listeners have no
entries to bind).

- **S1, ports**: a reload moves, adds and removes a virtual server's stream listeners as UDP sockets (V5a): each
  agent applies the new set on its own thread; a moved port keeps **accepting** (`draining`) until
  `POST /virtual-servers/{name}/ports/{port}/close` or a restart, and closing it **closes the connections it
  accepted**, so the move is over and its devices reconnect to the new port; a port of a kind the virtual server no
  longer has, and every listener of a removed one, closes at once with its connections; a port that cannot be bound is
  reported `failed` and the old one stays. Each connection and DTLS association remembers its listener. `/state` and
  `GET /virtual-servers` report draining and failed stream ports as UDP ones. `default`'s listeners stay restart-only.
  Considered: stopping the old port accepting at once (devices not moved yet could not reconnect) and leaving its
  connections open after the close (the move would end whenever they happened to reconnect).
- **S2, pools**: one slot table per transport of 65,535 slots (what a TACACS+ route numbers; about a megabyte each),
  each pool a count limit in it with free slots on a stack, so taking one never searches; pools resize and new ones
  come with a reload, the limits set before the listeners change so a new port finds its pool. The pools of a kind
  together fit the table, checked at start and on every reload, so each stays guaranteed; RadSec's and DTLS's, unbounded
  before, are now held to it too. A pool made smaller than its open peers keeps them and refuses new ones until they
  fall below it. `default`'s pools stay restart-only, as its ports.
- **S3, certificates**: a virtual server's own certificates are built in the reload's plan, so one that does not load
  fails the reload before anything changed; one whose settings did not change is kept as loaded, its reload counters
  going on. The commit gives them to the agents before the listeners change; each new connection or association reads
  them once, so open ones keep their engine and session. Without its own any more, a virtual server's listeners
  present `default`'s again. A TACACS+ listener over TLS needs a certificate, its own or `default`'s.
- **S4, stream NAS entries**, in two: **S4a** RadSec, DTLS and plain TCP; **S4b** TACACS+ devices, whose index the
  authorization workers and TACACS+ accounting also use. S4b: `TacacsDevices`, one immutable table of the devices by
  index with their settings, NAS entry and id, published in a reference the agent and the authorization workers share
  and in the login link; indexes kept as in S4a. Any change of a device's settings closes its connections, a new key
  included: an open plain connection would go on with a key its device no longer uses. The restart-only check of
  stream entries is gone with it. TACACS+ accounting now takes the virtual servers' names again when a reload changes
  them; it had them from start only, so a virtual server a reload added named its records `default`. S4a: `StreamClients`, one immutable table of the
  entries by index, each transport's by name, those found by certificate alone, which a reload builds in its plan
  and publishes after the NAS registry. An entry keeps its index on a transport for the life of the process; a new
  one gets the next never given, a removed one's is not given again (up to 65,535 since start, then a restart), so a
  request or reply under way never reaches another entry; a request whose entry was removed while it waited is
  dropped. A changed secret applies in place; an entry removed, moved to another virtual server or matched
  differently (addresses, client certificate identity) has its connections and associations closed by the agent,
  counted as `closed_by_reload`, so its device connects again and is bound anew.

## Review fixes (2026-12-18)
A review of virtual servers found, and this change fixes, with a test each:
- A removed virtual server's requests already queued for the workers were decided with `default`'s stores under its
  name; its own handler now stays at its index until the grace closes it.
- A virtual server's TACACS+ over TLS with a certificate of its own still needed `default`'s `tacacs.tls.*`; it needs
  a certificate, its own or `default`'s. A reload that leaves such a port without one is refused, and an accept that
  finds none, or any connection whose setup fails, now closes its socket instead of leaking it.
- CoA for a device behind an entry looked the address up in `default`'s entries only, and so could sign with the
  wrong secret: it looks in every virtual server's and sends nothing when the address is an entry of several.
- The configuration database: a row a reload refused made every SIGHUP fail; a refusal for a passing failure was never
  tried again; two rows on one port refused the one that held it; a row waiting for another's port stayed refused.
- Settings read at start only (`default`'s listeners and pools, which transports run, an existing virtual server's
  proxy settings) were accepted by a reload and ignored: a reload that changes one is refused (`RestartOnly`).
- A connection opened right after a reload that changed its entry was closed with the old ones (2026-12-18): the
  new table is in use at once, the closing happens when the agent next works, and a connection bound in between
  was among those closed, though it already had the new settings. Each table now carries the serial of its
  publication, a connection keeps the serial it was bound with, and a reload closes those bound before its table
  (TACACS+ devices, RadSec and TCP entries, DTLS associations). Found as a test that failed now and then in CI;
  `TacacsReloadTest` reproduces it without timing.
- A virtual server's own API token went on reaching its name after a reload removed it, also a virtual server of
  that name created anew from the configuration database: it stands for the virtual server only while that is one of
  the file.
- Two servers rotating one catch-all secret at once (a later review, 2026-12-18): each checked the overlap in its
  own process and then replaced the row, so the second pushed the original secret out while devices still used it.
  The check is now part of the `UPDATE` (`previous_until IS NULL OR previous_until <= now`): the second is `409`.

The rest of that review, in a second change:
- Ports the configuration cannot see: a reload that gives a virtual server a port another one still drains is
  refused; a port that failed to bind is tried again every 10 seconds, not only on the next reload; an API write
  answers which of its ports do not listen (`failedPorts`), and `/state` says `failed` with the reason.
- Loops over the open peers (CoA, housekeeping, closing) stop at the highest slot taken since start, not at the
  65,535 slots of the table: free slots are reused lowest first, so that stays near the most peers ever open.
- For operators: closing a port answers `409` for one it listens on, `404` for one it does not have; a draining port
  shows its `requests` (UDP) or `connections`; Access-Request results and a virtual server's own store look-ups have
  metrics per virtual server; a reload says what it changed.
- Code shared rather than repeated, each with its own tests: `StableIndexes` (indexes kept across reloads, behind the
  stream entries and the TACACS+ devices), `PortPlan` (what a reload does to one port, UDP and stream alike; a
  failed `port = 0` is now retried in its place on UDP too rather than taking a new slot), `StreamAgentCore`
  (listeners and certificates of the RadSec and TACACS+ agents), `ReloadPart` (what each stream agent takes from a
  reload, built at the check, put in use at the commit) and `ServerPorts.PortReport` (one port model for `/state`,
  the API and closing a port).

### UDP off (2026-12-19)

RADIUS over UDP was required of every virtual server: its accounting port opened its NAS table to the shared secret
of each entry with an address. A virtual server whose devices all come over RadSec, DTLS, TCP or TACACS+ (access
points with certificates, behind NAT) had two UDP ports open that nothing should use. `accounting.port` is now optional
for a virtual server with another transport: without it there are no UDP sockets for it at all — the accounting and
authentication agents open none, `/state` and `GET /virtual-servers` list none — and `auth.port` without it is refused,
as is a catch-all (RADIUS over UDP by nature). A reload adds or removes the UDP ports like any other: removed, they
close at once, as a removed stream listener does. The Helm chart's `server.virtualServers[].ports.acct` follows.
`default` keeps its UDP ports.

### Own authentication with a reload (2026-12-19, V5f)

A virtual server got or gave up authentication settings of its own (`virtual-server.<name>.auth.*`) with a restart
only, so a console could not offer "settings of its own" as a change. A reload now does both, as it already built a
new virtual server's handler: one that **gets** settings of its own gets its own handler, built from them before
anything changes (a store that does not open fails the reload, nothing applied); one that **gives them up** goes back
to `default`'s handler, and its own is retired like a removed virtual server's: requests already with the workers
are decided with it, then it closes after the grace. A login in the middle of an EAP conversation at that moment
starts again, as after a restart. Proxy settings of its own for a new virtual server stay restart-only (until ADR 0078,
2026-12-21, which reloads them). A write
through the API builds the virtual servers' own stores and closes them again before it is stored, so one that does
not open (a users file that cannot be read) is refused with why, not stored and left unapplied.

### Secret settings sealed (2026-12-19, V6e)

A virtual server with authentication of its own often needs a password: an SQL store's, an LDAP bind, an HTTP
store's token. Written through the API it sat in clear in the row's settings, and the API hid it on reading, so a
console could not save the row again without losing it. Such settings (`auth.*` and `proxy.*` keys naming a
password, a secret or a token, and `auth.cui.key`, `auth.eap.sim.pseudonym.keys`) now go in the write's `secrets`,
kept in `virtual_server_setting_secret` sealed under `config.secrets.key-file` and bound to the virtual server and
the key, as NAS entries' secrets are (ADR 0075). The API lists them by name only; a write keeps those it does not
name. One in clear in `settings` is refused unless it is a reference (`${env:…}`); a row written before keeps
working as it is. A TLS `.key` is a file's path, no secret, and the API shows it.

### Checking a store before saving (2026-12-20, V6f)

An SQL or LDAP store with a wrong URL or password showed only once logins failed. `POST
/virtual-servers/{name}/store-check` takes one store's settings as typed, builds it as a reload builds it, asks it
once for a user nobody has (so only reaching it counts) and closes it, within 10 s; it answers whether it was reached
and how long it took, or the store's own reason. A password not sent is the one sealed for that store. Nothing is
stored or changed, so a console can offer "Check it" next to a store before Save.

### Testing a login (2026-12-20, V5g)

Why a user cannot log in on a virtual server was found by tracing a real attempt from a device. `POST
/virtual-servers/{name}/login-test` builds a PAP Access-Request of the user, signed as from one of its NAS entries (or a
stand-in with default settings), and has the virtual server's own handler decide it as a request from the network,
with a trace forced on: the answer is the decision, the reason and the trace's steps (the request without the
password, the store that knew the user, groups, checks, limits, pools, rules, the reply). The request is marked dry:
an address is not leased from a pool (the step names the pool), a place is not held for Simultaneous-Use (the step
names the limit), the authentication log is not written. It answers whether a password is right, so it takes the
full token only and each test is logged with its user and decision, never the password.

## Consequences
- Each virtual server needs its ports opened: a firewall rule and, on Kubernetes, the Service's ports (the chart's
  values list them). More sockets per server; a few per virtual server.
- Virtual servers created through the API need the configuration database and the secrets key on every RADIUS
  server. File-defined ones need neither.
- Keeping users apart in the cluster needs no state-machine rule change (V3): the RADIUS servers compute the user
  keys the cluster stores and compares, and mix a virtual server's name in; `default`'s stay as they were.
- Records and the authentication log gain a `virtual_server` column; the sinks add it to existing tables.
- Management tools get one API for virtual servers, with the same validation as the file.

## Plan
- **V1** — this ADR; the model and its parser for file-defined virtual servers (`virtual-server.<name>.*`,
  `nas.<name>.virtual-server`) with their UDP ports, the port deciding the virtual server, `GET /virtual-servers`
  with port state in `/state`, metrics labelled by virtual server. Stores, EAP and session state are still shared.
- **V2** — per virtual server, in three parts. **V2a**: `virtual-server.<name>.auth.*`, the same keys as `auth.*`
  (stores in order and methods, EAP with its certificate and trusted CAs, TOTP, rules, counters, pools, CUI, the
  reject delay): its own when it has any, else `default`'s, never a mix; one handler per virtual server, the workers
  pick the one of the port the request reached. **V2b**: proxy realms and home servers: `virtual-server.<name>.proxy.*`, `.realm.*`, `.pool.*`, `.home.*`, its own
  together or `default`'s, one proxy per virtual server in the auth agent, home server names unique across them. **V2c**: a previous secret with its overlap, for any NAS entry
  (`nas.<name>.secret.previous`, `.until`): a request that fails with the current secret is checked with the
  previous one until then, and goes on with an entry carrying that secret, so its reply is signed with it; requests
  per secret counted.
- **V3** — the cluster's sessions, Simultaneous-Use and look-ups by user kept apart by virtual server. Done without a
  new state version: user keys are computed by the RADIUS servers, so another virtual server's mix a hash of its
  name in and `default`'s are unchanged (sessions are apart already, as NAS entry ids are unique); CoA by user names
  its virtual server; the store sweep leaves virtual servers with stores of their own alone; EAP-SIM/AKA sequence
  numbers stay per card.
- **V4** — in three parts. **V4a**: the virtual server in the authentication log (a `virtual_server` column, added to
  an older table; the JSON lines name it for one other than `default`) and in traces. **V4b**: in accounting records: an appended `virtualServer` in the
  command (schema version 10, empty for `default`, not read by the cluster, so no state version), passed by the
  exporter to events and session snapshots; a `virtual_server` column in the PostgreSQL sink (V6), `virtual_server` in
  the JSON of the file and Kafka sinks for one other than `default`; a closure without an event keeps the stored value. **V4c**: API tokens scoped to a virtual server: `virtual-server.<name>.api.token` on the CoA,
  trace and virtual servers APIs, next to their own tokens: its users and NAS entries only, trace conditions limited
  to its ports, itself only in the listing. *Amended 2026-12*: the tokens are those of the virtual servers in use,
  read at each request, so a reload's take effect without a restart; a virtual server stored in the configuration
  database has its own as a sealed secret (`api.token`, configuration migration V16), set and rotated by
  `POST /virtual-servers/{name}/api-token/rotate` with the previous one (`api.token.previous`) accepted until
  `api.token.previous.until`, and `api-token/end-overlap`; a virtual server of the file keeps its token there.
- **V5** — RadSec, DTLS, TCP and TACACS+ ports per virtual server; ports opened and closed without a restart and
  kept open after a change until closed; `server.exposed.ports` and the chart's values. **V5a**: a reload adds,
  removes and moves file-defined virtual servers' UDP ports. The agents apply the new set on their own threads when
  they next receive; a moved port keeps answering (`draining`) until `POST /virtual-servers/{name}/ports/{port}/close`
  or a restart, and a port that cannot be bound is reported `failed` while the old one stays. Numbers stay: a kept
  virtual server keeps its index, a new one gets the next never given, a removed one's is not given again until a
  restart, so routes, arrays and cluster keys by index never point at another. A socket slot is never reused either.
  A new virtual server gets its own authentication handler from the reloaded settings (and, since V5f, an existing
  one that gets or gives up such settings); one with proxy settings of its own, and `default`'s ports, still start
  with a restart (proxy settings reloaded since ADR 0078). **V5b**: RadSec and plain TCP listeners per virtual
  server (`virtual-server.<name>.radsec.port`, `.tcp.auth.port`, `.tcp.accounting.port`) with `default`'s RadSec
  certificate and trusted CAs; a connection is bound only to an entry of its listener's virtual server, by address or
  by certificate alone, and a stream request is its NAS entry's virtual server's. Set at start, as RadSec and TCP NAS
  entries are: a reload that changes them is refused. A certificate of its own per virtual server is a later step.
  (Both changed since: certificates per virtual server on 2026-12-17, and S1 to S4 below.)
  **V5c**: a DTLS socket per virtual server (`virtual-server.<name>.dtls.port`, a UDP port checked with its others)
  in the one DTLS server: each socket keeps its associations by peer address, so one address may talk to two
  virtual servers, while the association slots and routes stay shared; an association is bound only to an entry of
  its socket's virtual server, as in V5b. **V5d**: TACACS+ listeners per virtual server
  (`virtual-server.<name>.tacacs.tls.port`, `.tacacs.plain.port`) with `default`'s certificate and CA; a device is
  bound within its listener's virtual server and logs in with its stores; the rules file stays shared, and TACACS+
  accounting records name the device but not yet the virtual server (a later change to that record, done
  2026-12-17, below). **V5e**:
  `server.exposed.ports` lists the container ports the Service carries; each virtual server's listening ports
  missing from it are reported (`notExposed`) and logged at start. The chart's `server.virtualServers[]` writes the
  keys and puts every port in the Services, the pods, the network policy and `server.exposed.ports` from one list.
- **V6** — the configuration database: tables and migrations, sealed secrets, the write API, polling, port state
  rows. **V6a**: `config.sql.*`; the schema `radiusward_config` (its own `schema_version`, so it may share the sink's
  database) with `virtual_server` (name, settings JSON, `version` from a sequence, changed at and by); every server
  reads the rows at start (waiting `config.sql.start.timeout`) and every `config.sql.poll`, flattened by PostgreSQL
  (`jsonb_each`, so the server parses no JSON), and applies them with the file's settings through a reload, the file
  winning a name; a change that is refused is retried one virtual server at a time, so a bad row keeps only its own
  virtual server as it was. Read-only: rows are written with SQL; NAS entries and secrets stay in the file. The
  `number` column of the decision is not needed: indexes are each server's own (V5a) and the cluster keys users by
  name (V3). **V6b**: a catch-all (`catch-all.address`, never `/0`; `.identity`, `.vendor`) becomes the NAS entry
  `<name>-catch-all` with Message-Authenticator required; its secret lives in `virtual_server_secret`, sealed with
  AES-256-GCM (version byte, random nonce, the name as associated data) under `config.secrets.key-file`, with the
  previous one and its end during a rotation. **V6c**: the write API above with `config.api.token` (a virtual
  server's own token reads only); bodies read by a small strict JSON reader, no dependency; a write is checked by the
  start's checks and the reload's restart-only checks before it is stored, applied at once on the server that took
  it, and says `"applied": false` when that server still refuses it; `impact` lists NAS entries, ports and requests
  (sessions would need a cluster query per virtual server, left out). **V6d**: `server_port_state` written by every
  server on each check (delete and insert in one transaction), returned per virtual server with `stale` after three
  checks.

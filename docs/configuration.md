# Configuration

Properties files, one or more per process (`--config a.properties --config b.properties`, later files win).
Every key can be overridden by an environment variable — `cluster.node.id` → `RADIUSWARD_CLUSTER_NODE_ID` —
and values may reference the environment: `${env:NAS_SECRET}`, `${env:X:-default}` ([ADR 0010](adr/0010-configuration.md)).
Durations: `500ms`, `10s`, `5m`, `2h`, `1d`; sizes: `512`, `64k`, `4m`, `1g`, the same in every key, including the
sinks' and identity stores' settings. A number without a unit means milliseconds in the server's own keys and
seconds in `sink.<name>.timeout`; the other sink and store durations need their unit (`0` aside). A yes or no is
`true`, `yes`, `on` or `1`, or `false`, `no`, `off` or `0`, in any case and in every key, the plug-ins' included; any
other value stops the start with the key named, so a typo is never read as no. A port is a number up to 65535 (a
port to listen on may be 0: any free one; a server to reach, from 1). A choice, such as a transport or a method, is
accepted in any case. A value out of its range stops the start with the key, the range and the value named.
Examples: [config/local](../config/local).

RADIUS servers reload NAS entries, identity stores, counters, pools, TOTP, CUI, the reject delay, rules, the TACACS+ rules and trace conditions, proxy settings ([ADR 0078](adr/0078-proxy-settings-reloaded.md)), and
the [virtual servers](#virtual-servers-server) with their ports, connection pools, certificates, the NAS entries reached over RadSec, DTLS and TCP
and the TACACS+ devices, on SIGHUP or `POST /reload` ([ADR 0054](adr/0054-config-reload.md)). `default`'s listeners and pools, which transports run and
the CoA relay's listener (`proxy.coa.port`, and whether a home server relays CoA) need a restart; a reload that changes one of them is refused and says
which. A reload that changes realms, pools or home servers builds new proxies for them and sends new requests there at once; the replaced ones answer
their requests in flight, then close, and lose what a restart loses (connections, the home servers' status, realms found in DNS, their counters).
Proxies whose settings did not change are kept as they are.

## Common

| Key | Default | Meaning |
|---|---|---|
| `profile` | `small` | `small` \| `standard` \| `large` — Aeron term lengths, threading, idle strategy, logging ring, capacities ([ADR 0004](adr/0004-memory-budget.md)) |
| `management.http.enabled` | `true` | management HTTP server on/off |
| `management.http.host` | `127.0.0.1` | bind address (`0.0.0.0` inside a pod) |
| `management.http.port` | node: `9090+id`, server: `9189+server.id`, backup: `9090` | `/health`, `/ready` (a member: started, leader known, election closed, disk space left), `/state` |
| `cluster.members` | `localhost,localhost,localhost` | member hosts in member-id order (nodes and RADIUS servers) |
| `cluster.base.port` | `9000` | member *i* uses `base + 100·i + {ingress 0, consensus 1, log 2, catchup 3, archive 4, replication 5}` |

In the container image the entrypoint sets defaults (as environment variables, so files still win):
`cluster.data.dir=/var/lib/radiusward`, `cluster.aeron.dir=/dev/shm/radiusward-node`,
`server.aeron.dir=/dev/shm/radiusward-server`, `backup.data.dir=/var/lib/radiusward/backup`,
`backup.aeron.dir=/dev/shm/radiusward-backup`, `dictionary.dir=/etc/radiusward/dictionary.d`,
`management.http.host=0.0.0.0`; heap from `RADIUSWARD_PROFILE` ([docker.md](operations/docker.md)).

System properties: `radiusward.log.dir` (also write a rolling file), `radiusward.log.level` (default `INFO`).

## Cluster node

| Key | Default | Meaning |
|---|---|---|
| `cluster.node.id` | — (required) | index into `cluster.members` |
| `cluster.data.dir` | `.local/data` | archive and cluster directories go to `<dir>/node-<id>/` |
| `cluster.aeron.dir` | temp dir per node | Aeron media driver directory (`/dev/shm` on Linux) |
| `cluster.leader.heartbeat.timeout` | `1500ms` | leader failure detection; with the election timeout a crashed leader is replaced in ~2.2 s, below a 3 s NAS timeout ([ADR 0011](adr/0011-gateway-pipeline.md)) |
| `cluster.seed.timeout` | `0s` (off) | a member with an empty data directory first copies the latest snapshot and the log after it from the other members (Aeron ClusterBackup), so a replaced volume can rejoin after the log was purged; gives up after this long and starts empty, as a new cluster does. The Helm chart sets `20s` ([ADR 0063](adr/0063-seeding-a-replaced-member.md)) |
| `cluster.restore.from` | none | a backup directory ([ADR 0065](adr/0065-cluster-backup.md)): when the member's data directory is empty and seeding finds no member at all (`cluster.seed.timeout` must be set), it restores itself from there — after a lost quorum every member does and they go on from the backup's position. A cluster that answers always wins. Used on ECS with the backup's EFS volume mounted read-only ([aws-ecs.md](operations/aws-ecs.md)); clear the backup when you deliberately start a new cluster |
| `cluster.election.timeout` | `500ms` | how long a candidate waits for votes |
| `cluster.session.timeout` | `10s` | client session timeout |
| `cluster.version.hold` | `false` | keep a newer state-machine version off after an upgrade, so a rollback stays possible; activate with `admin activate-version` ([release.md](operations/release.md#upgrading-a-cluster)) |
| `cluster.client.sessions.max` | `256` | concurrent cluster client sessions: every RADIUS server, two per sink on every member, one position reporter per member, admin tools |
| `archive.file.sync.level` | `2` | `0` page cache, `1` fsync data, `2` fsync data + metadata; the archive catalog and the cluster's recording log and node state use the same level. Below `2` a power loss can lose acknowledged events or stop members from starting (`PowerLossIT`) |
| `archive.segment.length` | `128m` | archive segment file size, a power of two of at least the term length; the log is purged in whole segments. **Fixed per recording**: a change only affects recordings created afterwards |
| `log.purge.enabled` / `log.purge.dry.run` | `true` / `false` | purge the log below what nobody needs ([ADR 0014](adr/0014-log-purge.md)); dry run only logs |
| `log.purge.interval` | `1m` | how often a member reports its log position (also with `log.purge.enabled=false`) and purges. The state version it supports is reported within seconds of its start, whatever this is |
| `cluster.disk.min.free` | `1g` | below this free space in the data directory the member reports not ready (`/ready`, with the reason) and logs a warning; a full disk stops the member. `0` disables |
| `snapshot.interval` | `1h` | automatic snapshot on the leader; `0` disables |
| `service.max.sessions` | profile (small: 2,000,000) | session capacity; new sessions beyond it are rejected |
| `service.sim.subscribers.max` | `100000` | SIM subscribers whose EAP-AKA sequence number the cluster keeps (state version 8, [ADR 0061](adr/0061-eap-sim-aka.md)); beyond it a new subscriber gets no answer. Same on every member |
| `service.auth.reservations.max` | `65536` | simultaneous-use reservations held at once (state version 6, [ADR 0023](adr/0023-simultaneous-use.md)); beyond it limited users get no answer. Same on every member |
| `service.tombstone` | `1h` | how long a stopped session is kept to recognise retransmitted Stops and late Interims; an Interim for an unknown session with an Event-Timestamp older than this is stale and creates no session |
| `service.idle.timeout` | `2h` | remove sessions with no event for this long (lost Stop), unless their NAS entry sets `nas.<name>.idle.timeout`; the exported stop time is the session's last event or, from state version 12, its last Interim even without progress |
| `service.exact.key.window` | `15m` | remember exact keys of events without progress values |
| `service.sweep.interval` | `60s` | housekeeping timer; a sweep closes at most 10,000 idle sessions and, when more are left, runs again 100 ms later (state version 9, [ADR 0072](adr/0072-bounded-sweep.md)) |

## Cluster backup

`radiusward cluster-backup --config <file>` ([ADR 0065](adr/0065-cluster-backup.md), [backup.md](operations/backup.md));
it also reads `cluster.members`, `cluster.base.port`, `archive.file.sync.level` and `archive.segment.length` (the
cluster's value).

| Key | Default | Meaning |
|---|---|---|
| `backup.host` | `localhost` | the address the members reach the backup at (the pod IP on Kubernetes) |
| `backup.port` | `9900` | the first of its four UDP ports: consensus, catch-up, archive control, archive replication |
| `backup.data.dir` | `.local/data/backup` (image: `/var/lib/radiusward/backup`) | the copy, in a member's layout (`archive/`, `cluster/`) |
| `backup.aeron.dir` | temp dir (image: `/dev/shm/radiusward-backup`) | the backup's media driver directory |
| `backup.source` | `follower` | `follower`, `leader` or `any`: the member it copies from |
| `backup.interval` | `30m` | how often it fetches a newer snapshot |

`radiusward cluster-restore --from <backup dir> --config <cluster.properties>` copies a stopped backup into the empty
data directory of the member `cluster.node.id`.

## RADIUS server

| Key | Default | Meaning |
|---|---|---|
| `server.id` | `1` | distinct per RADIUS server |
| `server.listen.host` / `server.listen.port` | `0.0.0.0` / `1813` | RADIUS accounting socket; `::` listens on IPv6 and IPv4 (dual stack) for IPv6 NAS |
| `server.socket.receive.buffer` | `4m` | `SO_RCVBUF` of the RADIUS server's UDP sockets, DTLS's included; Linux grants at most `net.core.rmem_max` (often 208 KB: raise it as for Aeron) |
| `server.egress.host` | `localhost` | address the cluster sends replies to (the pod IP in Kubernetes) |
| `server.aeron.dir` | temp dir per process | embedded media driver directory |
| `server.threading` | `shared` (`dedicated` for large) | both agents on one thread, or one each |
| `server.idle.strategy` | profile: `backoff-100us` (small, standard), `busy-spin` (large) | how the RADIUS server threads wait when idle: `sleep-1ms` \| `backoff-1ms` \| `backoff-100us` \| `busy-spin`; trades CPU for latency (measurements in [testing/strategy.md](testing/strategy.md#latency-in-containers-phase-2)) |
| `server.pending.capacity` | profile (small: 16,384) | requests in flight; beyond it packets are dropped |
| `server.pending.timeout` | `5s` | forget a request with no commit (the next retransmit is submitted again) |
| `server.cluster.answer.timeout` | `5s` | commands waiting this long without a word from the cluster (no reply, no new leader) drop the cluster session and connect again, their requests submitted anew: the cluster closed the session without telling, as when a leader restarts as the same member before the others notice. Above a failover (heartbeat and election) |
| `server.shutdown.drain` | `0s` | after SIGTERM, report not ready (`/ready`) and keep answering this long before closing, so a load balancer stops sending first; the Helm chart sets `5s` ([ADR 0062](adr/0062-members-and-gateways-on-kubernetes.md)) |
| `server.retransmit.resubmit.after` | `1s` | a retransmit of a request pending longer than this is resubmitted ([ADR 0011](adr/0011-gateway-pipeline.md)) |
| `server.response.cache.ttl` | `30s` | how long committed requests are answered from the cache |
| `server.response.cache.entries` | profile (small: 262,144; standard: 1,048,576; large: 2,097,152) | the most answers the cache keeps, up to 48 bytes of heap each; when it is full the oldest is forgotten before its time, and a retransmission of it is answered through the cluster, which knows the event ([ADR 0011](adr/0011-gateway-pipeline.md)) |
| `server.auth.enabled` | `false` | answer Access-Requests (Phase 5); needs `auth.stores` ([below](#identity-stores)). Status-Server (RFC 5997) is answered on both ports with a valid Message-Authenticator; on the accounting port only while the RADIUS server is connected to the cluster |
| `server.auth.port` | `1812` | RADIUS authentication socket (non-blocking, [ADR 0020](adr/0020-authentication-path.md)) |
| `server.sessions.sql.url` / `.user` / `.password` | — / empty / empty | the PostgreSQL sink's database, read for the guests on each device behind a NAS entry ([ADR 0077](adr/0077-devices-behind-a-nas-entry.md)): its open sessions in `accounting_session` by `nas_device`, counted for the management API only, never on the packet path; a user that may only read that table is enough. Without it `GET /nas-clients/{name}/devices` lists no `guests` |
| `server.nas.devices.max` | `4096` | the devices listed per NAS entry that tells them apart by MAC ([ADR 0077](adr/0077-devices-behind-a-nas-entry.md)), from `0` (none) to `65536`; more are counted, not listed. 128 bytes each (512 KB for the default), allocated for such an entry once its first device sends |
| `server.auth.workers` | `4` | threads that decide Access-Requests (they may wait for an identity store; the socket thread never does) |
| `server.auth.pending` | `256` | Access-Requests between the socket and the workers (power of two); beyond it requests are dropped |
| `server.auth.reply.cache.entries` / `server.auth.reply.cache.ttl` | `4096` / `10s` | replies kept to answer retransmissions (RFC 5080) |
| `server.auth.reservation.timeout` | `1s` | how long a worker waits for the cluster's answer for a user with `Simultaneous-Use`; without one the request is not answered ([ADR 0023](adr/0023-simultaneous-use.md)) |
| `server.auth.reservation.ttl` | `60s` | how long a granted place waits for the device's Accounting-Start (1s–65535s) |
| `dictionary.dir` | `/etc/radiusward/dictionary.d` | operator dictionaries, loaded after the bundled set if the directory exists |
| `debug.enabled` | `false` | allows `debug.*` keys; never in production |
| `debug.response.delay` | `0` | hold Accounting-Responses back (tests only; requires `debug.enabled=true`) |
| `debug.state.version.supported` | code's version | pretend the member's release knows another state version, to test upgrades (tests only; requires `debug.enabled=true`) |

## Virtual servers (server)

Several RADIUS services on one cluster, each on UDP ports of its own: the port a request arrives on decides which one
answers it, with its own NAS entries ([ADR 0074](adr/0074-virtual-servers.md)). `default` is everything above
(`server.listen.port`, `server.auth.port` and the NAS entries without `virtual-server`); a configuration without
`virtual-server.*` works as before.

| Key | Default | Meaning |
|---|---|---|
| `virtual-server.<name>.accounting.port` | — | its UDP accounting port. Required, unless it has another transport (`radsec.port`, `dtls.port`, `tcp.auth.port`, `tacacs.tls.port` or `tacacs.plain.port`): without it the virtual server has no UDP sockets at all, its devices reach it on the others only; a catch-all, being UDP, then is refused |
| `virtual-server.<name>.auth.port` | — | its UDP authentication port; required while `server.auth.enabled` and it has UDP (`accounting.port`), refused without either |
| `virtual-server.<name>.listen.host` | `server.listen.host` | the address its sockets listen on |
| `virtual-server.<name>.radsec.port` | — | its RadSec (RADIUS over TLS) port; needs `radsec.enabled`, whose certificate, trusted CAs and versions it uses; moves with a reload as its UDP ports do |
| `virtual-server.<name>.dtls.port` | — | its RADIUS over DTLS port (UDP); needs `radsec.dtls.enabled`, whose certificate and trusted CAs (`radsec.*`) it uses; moves with a reload |
| `virtual-server.<name>.tacacs.tls.port`, `.tacacs.plain.port` | — | its TACACS+ ports over TLS and plain ([tacacs.md](tacacs.md)), open whether or not one of its NAS entries uses them yet; need `tacacs.enabled`, TLS also `tacacs.tls.*`, whose certificate and CA it uses; move with a reload |
| `virtual-server.<name>.tcp.auth.port`, `.tcp.accounting.port` | — | its plain RADIUS over TCP ports, both or neither; need `radius.tcp.enabled`; move with a reload |
| `virtual-server.<name>.radsec.certificate`, `.radsec.key`, `.radsec.ca` | `default`'s | a certificate of its own for its RadSec and DTLS listeners, its key and the CAs its devices' certificates must chain to: all three or none. With them it presents only its certificate, trusts only its CA, and its other TLS settings (`.radsec.revocation`, `.crl`, `.ocsp.url`, `.ocsp.timeout`, `.revocation.soft.fail`, `.reload`, `.session.timeout`, `.versions`) are its own too, at the built-in defaults when unset, never `default`'s; any of these without `.radsec.certificate` is refused. Needs `radsec.port` or `dtls.port`; the files reload as `default`'s, and a reload changes the settings: new connections take the new certificate, open ones keep their session, and one that does not load fails the whole reload |
| `virtual-server.<name>.tacacs.tls.certificate`, `.tacacs.tls.key`, `.tacacs.tls.ca` | `default`'s | the same for its TACACS+ listener over TLS, with `.tacacs.tls.revocation`, … as `tacacs.tls.*` (TLS 1.3 only); needs `tacacs.tls.port` |
| `virtual-server.<name>.radsec.connections` | `256` | its own pool of RadSec and plain TCP connections, which they share as `default`'s share `radsec.connections`; with a RadSec or TCP port only; `radsec.connections` and every virtual server's together at most 65,535; changes with a reload: made smaller than its open connections, it keeps them and takes no new ones until they fall below it |
| `virtual-server.<name>.dtls.associations` | `256` | its own pool of DTLS associations; with `dtls.port` only; `radsec.dtls.associations` and every virtual server's together at most 65,535; changes with a reload, as above |
| `virtual-server.<name>.tacacs.connections` | `256` | its own pool of TACACS+ connections; with a TACACS+ port only; `tacacs.connections` and every virtual server's together at most 65,535; changes with a reload, as above |
| `virtual-server.<name>.api.token` | — | a bearer token that reaches this virtual server only, on the CoA, trace and virtual servers APIs; at least 16 characters, its own (never another's or an API's own token), use `${env:...}`; changes at a reload. A virtual server stored in the configuration database has its own instead as a sealed secret, set and rotated with `POST /virtual-servers/{name}/api-token/rotate` |
| `server.exposed.ports` | — | the container ports the Kubernetes Service carries, as `1812/udp, 2083/tcp`; the Helm chart writes it. Set, each virtual server's listening ports missing from it are named in `/state` and `GET /virtual-servers` (`notExposed`) and logged at start. Unset, nothing is said |
| `config.api.token` | — | bearer token of `/virtual-servers` on the management port: reading, closing a drained port and, with the configuration database, the writes ([below](#virtual-servers-from-the-configuration-database-server)); at least 16 characters, use `${env:...}`; without it there is no API. A virtual server's `ports` list every port it listens on: `default`'s RadSec, DTLS and TACACS+ listeners of `radsec.*` and `tacacs.*` included |

Each virtual server with RadSec, plain TCP, DTLS or TACACS+ listeners has connection pools of its own, as
`default` has `radsec.connections`, `radsec.dtls.associations` and `tacacs.connections`: a connection takes a slot
of the pool of the virtual server whose listener it reached, and one that finds that pool full is closed right after
accepting (a DTLS ClientHello is dropped). So connections to one virtual server's port, a flood of handshakes
included, never take `default`'s slots or another virtual server's. `default`'s pools are sized at start and a
virtual server's change with a reload; the most connections a server holds is the sum of all of them: allow as many open files (`LimitNOFILE`, the container's
`nofile`), roughly 256 for each pool of each virtual server, plus `default`'s, plus a few hundred. `/state`
(`pools`, per virtual server: `size`, `open`, `refused`), `GET /virtual-servers` (`pools`) and `/metrics`
(`radiusward_server_virtual_server_connection_slots`, `_connections` and `_connections_refused_total`, by
`virtual_server` and `pool`: `radsec` for RadSec and TCP, `dtls`, `tacacs`) show each one.

```properties
virtual-server.harbour-guests.accounting.port = 21813
virtual-server.harbour-guests.auth.port       = 21812
nas.harbour-aps.address        = 81.2.69.160/29          # the hotel's public range
nas.harbour-aps.secret         = ${env:HARBOUR_SECRET}
nas.harbour-aps.identity       = called-station-id
nas.harbour-aps.virtual-server = harbour-guests
```

- **Names** are lower-case letters, digits and `-`, at most 31 characters; `default` is taken. A port, on the same
  address or on a wildcard one, belongs to one socket: one used twice is refused, `default`'s, DTLS's, RadSec's and
  TCP's included (UDP and TCP ports are apart).
- **NAS entries** are looked up within their virtual server, so the same address may be an entry in two of them, each
  with its own secret. An entry of another virtual server is reached over UDP on its ports, and with `radsec = true`,
  `tcp = true`, `dtls = true`, `tacacs = true` or `tacacs.key` on its RadSec, TCP (V5b), DTLS (V5c) or TACACS+
  (V5d) listener, which it then needs. A connection or DTLS association to a virtual server's listener is bound only
  to that virtual server's entries, by address or, over TLS and DTLS, by certificate alone (an entry without an
  address, with `radsec.identity`, `dtls.identity` or `tacacs.identity`), and its requests and TACACS+ logins are
  that virtual server's. `nas.dynamic.*` and CoA's look-ups by address stay with `default` for now.
- **Authentication of its own**: `virtual-server.<name>.auth.*` takes every key of `auth.*` (stores in order and
  their method opt-ins, credential verifiers, EAP with its certificate and trusted CAs, TOTP, rules, counters, IP
  pools, CUI, the time zone, the reject delay). A virtual server with any of them decides with those only; one with
  none uses `default`'s `auth.*`. Never a mix: a key it does not set is not taken from `default`.
  `virtual-server.<name>.auth.port` is its port, not such a setting. The authentication log (`auth.log.*`) and the
  plug-in directory stay the process's, and its own pools use `default`'s pools database (`auth.pool.sql.*`,
  `auth.pool.sessions`) unless it sets its own. Pool names are unique across virtual servers, and two pools in one
  database never share an address or prefix: `ip_pool` is keyed by pool and address, so they would give it out twice.
  Such a change is refused before it is stored; a row of the configuration database that clashes (stored by an
  earlier version) is not applied, at start or at a reload, and says so.

  ```properties
  virtual-server.harbour-guests.auth.stores                = lobby
  virtual-server.harbour-guests.auth.store.lobby.type      = sql
  virtual-server.harbour-guests.auth.store.lobby.url       = jdbc:postgresql://db/harbour
  virtual-server.harbour-guests.auth.reject.delay          = 0s
  ```

  A virtual server's own stores show in `/metrics` with a `virtual_server` label
  (`radiusward_server_store_lookups_total`, `radiusward_server_store_lookup_seconds`), `default`'s without one; its
  own EAP certificate as `radiusward_tls_certificate_expiry_timestamp_seconds{use="eap:<name>"}`. The TACACS+ groups
  and the CoA sweep of stores are `default`'s, and so are the inner proxy's realms unless it has realms of its own
  (below).
- **Proxying of its own**: `virtual-server.<name>.proxy.*`, `.realm.*`, `.pool.*` and `.home.*` take the keys of
  [Proxying](#proxying-server). With any of them a virtual server proxies to its own realms and home servers only;
  without `proxy.enabled = true` among them it proxies nothing, whatever `default` does. With none it uses
  `default`'s. A virtual server with its own authentication settings and `proxy.inner` sends its inner users to its
  own realms. Home server names are unique across virtual servers (their metrics stay apart); CoA from home servers
  (`home.<id>.coa`) is relayed for `default`'s only, and looks the user and NAS up in every virtual server that uses
  `default`'s realms (one found in two is not delivered); the `radius` sink forwards the accounting of `default`'s
  virtual server only, unless its `virtual-servers` lists others. As for `default`, proxy settings change with a
  reload ([ADR 0078](adr/0078-proxy-settings-reloaded.md)), and so does a new virtual server's.

  ```properties
  virtual-server.harbour-guests.proxy.enabled         = true
  virtual-server.harbour-guests.home.chain-a.address  = 198.51.100.7:1812
  virtual-server.harbour-guests.home.chain-a.secret   = ${env:CHAIN_SECRET}
  virtual-server.harbour-guests.pool.chain.servers    = chain-a
  virtual-server.harbour-guests.realm.chain.name      = hotelchain.example
  virtual-server.harbour-guests.realm.chain.pool      = chain
  ```
- **Named in the logs**: the authentication log has the virtual server of every decision (`virtual_server` in
  PostgreSQL; `"virtualServer"` in the JSON lines, there only for one other than `default`, so `default`'s lines read
  as before), and a trace's first line says `of virtual server <name>`. So do the accounting records: the
  PostgreSQL sink's `virtual_server` in `accounting_session` and `accounting_event` (rows from before read
  `default`), and `virtual_server` in the JSON of the file and Kafka sinks (only for one other than `default`).
- **Its own API token** (`virtual-server.<name>.api.token`), for a venue's portal or an operator of one virtual
  server, works next to `coa.api.token`, `trace.api.token` and `config.api.token`, which keep reaching everything;
  an API is offered when any of its tokens is set. The tokens are those of the virtual servers in use, read at each
  request: a reload's take effect at once, and once a reload has removed a virtual server its token reaches nothing.
  A virtual server stored in the configuration database gets its token from `api-token/rotate` (below), sealed like its
  other secrets, with the previous one accepted for an overlap.
  With it: CoA and Disconnect by user only for its users
  (`virtual-server=` defaults to it; another's is a 403), by NAS entry and session only for its entries; trace
  conditions that match only requests on its ports, and only its own conditions listed and removed;
  `GET /virtual-servers` lists only itself, and another's name is a 404.
- **Its own users in the cluster**: sessions, Simultaneous-Use and the look-ups of CoA and Disconnect by user name are
  kept apart per virtual server, so "alice" in one is not "alice" in another. `default`'s are as before; CoA by user
  takes `virtual-server=<name>` (default `default`), by NAS entry and session it needs nothing (an entry is one
  virtual server's). The store sweep (`coa.sweep.*`) looks at sessions of virtual servers that decide with `default`'s
  stores and leaves those with stores of their own alone. EAP-SIM/AKA sequence numbers stay per card, whichever
  virtual server it logs in to. A session that started before a server ran this version keeps its old key until it
  ends.
- **Reload** applies changed NAS entries, their virtual server included, and each virtual server's own stores,
  rules and reject delay, and adds, removes and moves virtual servers without a restart (V5a):
  - a **new** one opens its ports, with authentication settings of its own if it has them;
  - one that **gets or gives up** authentication settings of its own (`virtual-server.<name>.auth.*`) decides with
    them, or with `default`'s, from then on; its own stores, built before anything changes, close after the grace
    once given up, and an EAP conversation in progress at that moment starts again (V5f);
  - a **removed** one closes its ports (its NAS entries went with it);
  - one whose **port or address changed** opens the new port and keeps the old one answering, `draining`, so NAS
    clients can be moved over; close it with `POST /virtual-servers/<name>/ports/<port>/close` (`202`; `404` for an
    unknown virtual server or a port it does not have; `409` for the port it listens on now, or a port of `default`'s;
    the full token only) or a restart. The API lists a draining port with what still uses it: `requests` received
    there (UDP) or `connections` still open (RadSec, TCP, TACACS+), so it is closed once NAS clients have moved. RadSec, TCP, DTLS and TACACS+ ports move alike: the
    old one keeps accepting connections until it is closed, and closing it closes the connections it accepted, so
    their devices reconnect to the new one; a virtual server's port of a kind it no longer has closes at once, with
    its connections. A new port that cannot be bound is reported `failed`
    with the reason (in `/state` and the API) and tried again in its place every 10 seconds and on the next reload,
    and the old one keeps listening; moving back to a port still draining listens there again. A reload that gives
    another virtual server a port still draining is refused: close the draining one first.

  Each reload logs, and `POST /reload` answers, what it changed: virtual servers added, removed and those whose ports
  moved, NAS entries added, removed and changed (addresses, secret, vendor or virtual server; never the secret
  itself), identity stores added, removed or asked in another order (`auth.stores`), or `nothing changed`.

  NAS entries reached over RadSec, DTLS and plain TCP come, go and change with a reload too: a new one is found by
  its next connection; one removed, moved to another virtual server or matched differently (its addresses or its
  client certificate's `identity`) has its open connections and DTLS associations closed, so its device connects again
  and is bound anew; one whose secret alone changed keeps them. Between restarts, up to 65,535 indexes may be given
  across the three transports (an entry on two has two), removed ones included. TACACS+ devices (`nas.<name>.tacacs`,
  `.tacacs.key`, `.tacacs.identity`) alike, except that a device whose settings change in any way — its key too —
  has its connections closed, as an open plain connection would go on with a key the device no longer uses; up to
  65,535 devices may be given an index between restarts.

  Still with a restart only, and refused by a reload that changes them (it then changes nothing): `default`'s address,
  ports and pools (`server.listen.*`, `server.auth.port`, `radsec.port`, `radsec.connections`, `radsec.dtls.port`,
  `radsec.dtls.associations`, the `radius.tcp.*` and `tacacs.*` ports, `tacacs.connections`); turning authentication,
  RadSec, DTLS, TCP or TACACS+ on or off; the CoA relay's listener (`proxy.coa.port`, and whether a home server relays
  CoA). A reload that leaves a virtual server's TACACS+ TLS port without a certificate, its own or `default`'s, is
  refused too.

  Not refused, but read at a restart only: `default`'s certificate settings (`radsec.*`, `tacacs.tls.*`; the files they
  name are read again when they change, `radsec.reload`) and the APIs' own tokens (`config.api.token`, `coa.api.token`,
  `trace.api.token`, `reload.api.token`). A virtual server's certificates and its `api.token` change with a reload.

  A removed virtual server's number is not given to another until a restart; after 255 added since start a reload asks
  for one. Its own stores close 30 s after it is removed, so requests already with the workers finish.
- **Renaming** a virtual server is removing one and adding another: open sessions keep the old name's user keys, so
  Simultaneous-Use and CoA by user under the new name do not see them until they end.
- **Seen in** `/state` (`virtualServers`: ports, their state, `draining` ports and the reason a new one `failed`,
  `radsec`, `tcp`, `dtls` and `tacacs` listeners, `notExposed` ports,
  requests, packets from unknown addresses, `authentication`
  `own` or `default`, `proxy` `own`, `default` or `none`), `/metrics`
  (`radiusward_server_virtual_server_requests_total{virtual_server, socket}`,
  `radiusward_server_virtual_server_unknown_nas_total{virtual_server}`, its connection pools below) and `GET /virtual-servers` with
  `config.api.token` (the same, a draining or failed port as a further entry with its `state`, each one's NAS
  entries by name, its stores in order and the realms it proxies, and for each TLS listener `certificate`: `own` or
  `default`, with `trustedCas`, the subjects of the CAs a device's certificate must be signed by; never a secret).
  Its `authentication` says what it decides with, its own `auth.*` or `default`'s, as applied: `storeDetails` (each
  store in order with its `type`, the login methods it answers — `pap` always, `chap` and `mschap` as opted in — its
  `verifier`, and a users file's `path`), `eap` (`methods` in order, the `certificate` it presents and the `trustedCas` a client's must be
  signed by; `peapInner` and `ttlsInner`, the methods PEAP and TTLS offer inside their tunnel, empty when not offered;
  `tlsVersions`), `totp` (`mode`, `digits`), `rejectDelayMillis`, `pools`, `counters`, `rules` (whether a rules file is
  set) and `timeZone` when set. The list starts with `transports`: whether a virtual server's ports may use
  authentication (`auth`, `server.auth.enabled`), RadSec (`radsec`), DTLS (`dtls`), plain TCP (`tcp`) and TACACS+
  (`tacacs`) on this server. Each changes with a restart only, so a form can offer only those instead of finding out
  from a refusal.
- **On Kubernetes** the chart's `server.virtualServers[]` writes these keys and adds the ports to the Services, the
  pods and the network policy, and `server.exposed.ports` from the same list; its `tls` mounts a virtual server's
  own certificate Secrets and writes their paths ([kubernetes.md](operations/kubernetes.md)).

## Virtual servers from the configuration database (server)

[ADR 0074](adr/0074-virtual-servers.md), V6a: virtual servers kept in PostgreSQL, next to the file's. Each RADIUS
server reads them at start and every `config.sql.poll`, and applies a change as a reload does: a new one opens its
ports, a removed one closes them, a moved port drains (as in [Virtual servers](#virtual-servers-server)).

| Key | Default | Meaning |
|---|---|---|
| `config.sql.url` | — | JDBC URL of the configuration database, e.g. `jdbc:postgresql://db:5432/radius`; unset, there is none |
| `config.sql.user`, `config.sql.password` | — | its credentials; the password as `${env:...}` |
| `config.sql.poll` | `5s` | how often the rows are read again |
| `config.sql.certificates.dir` | the temp dir's `radiusward-certificates-<server.id>` | where this server writes the certificates of the configuration database to load them ([ADR 0076](adr/0076-certificates-in-the-configuration-database.md)); rebuilt from the database at start, the directory and the keys readable by the server's user only |
| `config.sql.activity` | `30s` | how often this server writes its NAS entries' activity, unknown senders and the devices behind entries (`nas_client_activity`, `nas_unknown_sender`, `nas_device_activity`): only entries that changed, on the database's thread, never on the packet path; at start it reads back what it wrote, so its totals go on over a restart |
| `config.sql.start.timeout` | `30s` | how long a start waits for the database before it fails: the file's NAS entries may name its virtual servers |
| `config.secrets.key-file` | — | the key that seals catch-all secrets, NAS entries' secrets and virtual servers' secret settings in the database: 32 bytes as base64 (`openssl rand -base64 32`) or 64 hex digits, the same file on every RADIUS server and nowhere else; without it a row with a catch-all is refused |
| `config.sql.schema.manage` | `auto` | `auto` creates the schema `radiusward_config` and applies its migrations; `validate` only checks them; `none` leaves them to a DBA (`radiusward admin export-schema --type config`) |

The tables live in their own schema, `radiusward_config`, so the database may be the PostgreSQL sink's without
mixing their migrations. A row of `radiusward_config.virtual_server` is one virtual server: its `name` (as the file's,
never `default`) and its `settings`, a JSON object of the keys a file's `virtual-server.<name>.*` has, without the
prefix, as strings, numbers or booleans; each change takes a new `version` from `virtual_server_version`.

```sql
INSERT INTO radiusward_config.virtual_server (name, settings, changed_by)
VALUES ('harbour-guests', '{"accounting.port": 21813, "auth.port": 21812, "auth.stores": "guests"}', 'ops');
UPDATE radiusward_config.virtual_server
   SET settings = '{"accounting.port": 21813, "auth.port": 21822}',
       version = nextval('radiusward_config.virtual_server_version'), changed_at = now()
 WHERE name = 'harbour-guests';
```

- **The same validation** as the file's: a row is read by the same parser and applied by a reload, so what a reload
  refuses (an unknown pool of a realm, a home server name used twice) is refused here too.
- **A row that does not validate** keeps its virtual server as it was (absent if it never validated); the others are
  applied. It is logged once per version and listed in `/state` (`configDatabase.refused`), as is a nested value and
  a name the file defines too (the file's is used).
- **NAS entries** stay in the file, apart from a catch-all: a file entry joins a virtual server of the database with
  `nas.<name>.virtual-server`.
- **A catch-all** (V6b): settings `catch-all.address` (one address or network its devices send from, never all of
  them, `0.0.0.0/0` or `::/0`) and optional `catch-all.identity`, `catch-all.vendor` and `catch-all.unknown`
  (`allow` or `refuse` the devices not registered, [ADR 0077](adr/0077-devices-behind-a-nas-entry.md)) make the NAS entry
  `<name>-catch-all` of the virtual server, Message-Authenticator required. Its shared secret is generated by the
  API and kept in `virtual_server_secret` sealed with AES-256-GCM under `config.secrets.key-file`, bound to the
  virtual server's name: the database, its backups and anyone reading them never see it. During a rotation the
  previous one is kept, sealed, with the time it stops being accepted.
- **Secret settings** (V6e): an `auth.*`, `proxy.*` or `home.*` setting naming a password, a secret or a token (an identity
  store's `password` or `bind.password`, a verifier's `machine.password`, an HTTP store's `token`, a home server's
  `secret`), and `auth.cui.key` and `auth.eap.sim.pseudonym.keys`, are sent in the write's `secrets`, not its
  `settings`: kept in `virtual_server_setting_secret`, sealed under `config.secrets.key-file` and bound to the virtual
  server and the key, opened only into the RADIUS servers' configuration. In `settings` such a value is refused,
  unless it only names where it comes from (`${env:…}`). A TLS `.key` is a file's path and stays a setting.
- **An unreachable database** keeps every virtual server as it is and is reported (`configDatabase.error`); a start
  waits `config.sql.start.timeout` for it, then fails.
- **Reload** (SIGHUP, `POST /reload`) reads the file again with the rows in use. Rows a reload refused stay
  refused and do not fail it: when the file and every row do not reload together, the file goes in with the rows
  that run and the others are tried one at a time. A file that does not reload even then is refused whole.
- **A refused row** is named by the key at fault (two rows on one port: the one that came second), and is tried again
  at the next check when it failed for something other than its settings (a store that would not open, a file
  missing a moment), though nothing changed. Rows tried one at a time get as many passes as apply something, so a row
  taking the port another leaves gets in.
- **Seen in** `/state` (`configDatabase`: rows, applied, last check, error, refused; a virtual server's `source` is
  `database`) and `GET /virtual-servers` (`source`).
- **Port state** (V6d): on every check each RADIUS server writes its ports to `server_port_state` (server id, virtual
  server, transport, address and port, `listening`, `draining` or `failed` with the bind error, requests per minute
  of the UDP sockets, whether `server.exposed.ports` has it), so a client reads every server's from one place.

The write API (V6c) on the management port, with `config.api.token` (a virtual server's own token reads only), JSON in
and out. Every write is checked as a start and a reload would check it, a refusal named by its setting; it is stored,
applied at once by the server that took it and by the others at their next check, and logged with the settings it
changed, never a value or a secret.

| Request | Answer |
|---|---|
| `POST /virtual-servers` with `{"name": "harbour-guests", "settings": {"accounting.port": 21813, "auth.port": 21812, "catch-all.address": "81.2.69.160/29"}}` and optional `"secrets": {"auth.store.db.password": "…"}` | `201` with its `version` and, for a catch-all, the generated `secret`, shown this once |
| `GET /virtual-servers/{name}` | its ports, `version` (also as `ETag`), `settings`, `secrets` (the secret settings it has, by name only), `catchAll` and `servers`: every RADIUS server's ports from `server_port_state`, `stale` when that server has not reported for three checks |
| `PUT /virtual-servers/{name}` with `If-Match: <version>` and `{"settings": {...}, "secrets": {...}}` | `200` with the new `version`; `412` when someone changed it since, `428` without `If-Match`; a catch-all added gets a secret, one taken away loses it; `secrets` sets those it names, `null` removes one, the others are kept |
| `DELETE /virtual-servers/{name}` with `If-Match: <version>` | `204`; its secret goes with it; `412` when someone changed it since, `428` without `If-Match` |
| `POST /virtual-servers/{name}/secret/rotate` with `{"overlap": "24h"}` | a new `secret`, shown once; the previous one is accepted until `previousUntil` (at most 30 days) |
| `POST /virtual-servers/{name}/secret/end-overlap` | only the new secret from now on |
| `POST /virtual-servers/{name}/api-token/rotate` with `{"overlap": "24h"}` | a stored virtual server's own API token: a new `token`, shown once, stored sealed; the previous one, if any, is accepted until `previousUntil` (at most 30 days, `0s` ends it at once). Refused (`409`) while a previous one is still accepted, and for a virtual server of the file, whose token is set there |
| `POST /virtual-servers/{name}/api-token/end-overlap` | only the new API token from now on |
| `GET /virtual-servers/{name}/impact` | what deleting it stops: its NAS entries, its ports, its requests so far |
| `POST /virtual-servers/{name}/store-check` with `{"store": "staff", "settings": {"type": "sql", "url": "jdbc:postgresql://db/radius", "user": "radius"}, "secrets": {"password": "…"}}` | whether that identity store opens and answers with the settings as typed, before they are saved: built as a reload builds it, asked once for a user nobody has, closed; `{"ok": true, "millis": 40}` or `{"ok": false, "message": "not reached: …"}`, at most 10 s; a secret not sent is the one sealed for that store, if it has one; nothing is stored |
| `POST /virtual-servers/{name}/login-test` with `{"user": "nemo", "password": "…", "nas": "lobby-ap", "attributes": {"Called-Station-Id": "…"}}` | how it would decide that PAP login, without a device: its own handler decides it as a request from the network, from NAS entry `nas` of it (optional; a stand-in with default settings without), and `{"decision": "Access-Accept", "reason": "…", "steps": [...]}` tells how, as a trace does (the request, the store that knew the user, limits, pools, rules, the reply), never the password. Nothing is leased from a pool, no place is held for Simultaneous-Use, the authentication log is not written; the full token only, and each test is logged with its user and decision |

A refused write answers `422` with `[{"field": "auth.port", "message": "..."}]`. A row holds no `api.token` (make
one with `api-token/rotate`). `GET` hides a setting that names a secret (`password`, `secret`,
`token`, `key`) unless it is an `${env:...}` reference, and shows a stored row this server has not applied, with
`"applied": false` and why. `DELETE` of a virtual server the file's NAS entries still name is `409`, as is a second
rotation while the previous secret is still accepted (end the overlap first), on whichever server it is asked: the
database checks it with the change, so of two servers rotating at once one is refused. The API answers on a thread of its
own, so a slow database never holds up `/health` or `/ready`; a database failure is said without its host or user,
which go to the log. Port state is `stale` by the database's clock; rows of a server gone for a day are removed.
What a reload would refuse (a realm naming a server group that does not exist, a rewrite the dictionary does not know, an IP pool
whose range or lease does not parse, the CoA relay's listener) is refused before it is stored, and
so is a virtual server's own identity store that does not open (a users file that cannot be read, a store whose
settings are wrong): each is built and closed again as a reload would, so the write answers why instead of being
stored and not applied. A write that is
stored but that this server then cannot apply says `"applied": false` with the reason, also listed in `/state`. A
write applied whose port does not listen within 2 seconds (taken by another program) lists it in `"failedPorts"`
(`socket`, `transport`, `port`, `error`); it is tried again until it is free. A
virtual server of the file is `409`, as is a write without a configuration database.

The other answers: a request without a valid token is `401`; a write or a port close with a virtual server's own
token `403`; an unknown virtual server `404`; a body that is not JSON `400`, one over 64 KiB `413`; a replacement or
deletion without `If-Match` `428`, with a version changed since `412`; any other method or path `405`; a virtual
server that exists already, or a rotation for one without a catch-all, `409`; a database that cannot be read or
written `503`, without its host or user; a fault of the server itself `500`, with the cause in its log. The scheme's
name in `Authorization: Bearer <token>` is read in any case, the token exactly.

### NAS entries in the configuration database

NAS entries live in the configuration database too ([ADR 0075](adr/0075-nas-entries-in-the-configuration-database.md)):
a row of `radiusward_config.nas_client` is one entry, its `settings` every key a file's `nas.<name>.*` takes without
the prefix (`address`, `vendor`, `virtual-server`, `message-authenticator`, `identity`, `radsec`, `radsec.identity`,
`dtls`, `tcp`, `tacacs`, `coa.address`, `auth.stores`, `idle.timeout`, …). Its secrets (`secret`, `radsec.secret`,
`dtls.secret`, `tacacs.key`, `coa.secret`) are kept apart in `nas_client_secret`, sealed under
`config.secrets.key-file` and bound to the entry and the key; a setting named like a secret is refused. A row is
applied as a reload applies the file's entries, on every transport, by every RADIUS server within `config.sql.poll`;
one that does not validate keeps that entry as it was and is listed in `/state` (`configDatabase.refused`, as
`nas:<name>`). A name the file has, or a virtual server's catch-all (`<name>-catch-all`), is the file's or the
catch-all's: a row of that name is refused. A virtual server of the database that a NAS row names cannot be deleted
(`409`). An entry without a secret (RadSec or DTLS known by its certificate alone) needs no key file.

The API is `/nas-clients` on the management port, with `config.api.token`; a virtual server's own token reads its
own entries only and writes nothing:

| Request | Answer |
|---|---|
| `GET /nas-clients` (optionally `?virtual-server=harbour-guests`) | `nasClients`: every entry this server runs — the file's (`source: file`), the database's (`database`, with `version`) and the catch-alls (`catch-all`) — with `virtualServer`, `settings` and `secrets` (the names of those set, never a value); a stored row this server does not run with `"applied": false` and why |
| `GET /nas-clients/{name}` | the same for one, with its `version` also as `ETag` |
| (both, each entry) | `activity` of every RADIUS server, since each first counted the entry (this server's live, the others' as they last wrote them, within `config.sql.activity`; without a configuration database, this server's since it started): `access` (Access-Requests), `accounting` (accounting requests, over UDP, RadSec, TCP and DTLS), `accepted`, `rejected`, `lastSeen` (its last request) and `lastFrom` (the IPv4 address it came from; a stream's is not known); kept over a reload by name and over a restart in the database. TACACS+ is not counted here |
| `GET /nas-clients/{name}/devices` (optionally `?q=a4-83` or `?q=lobby`, `?state=new` (`registered`, `new`, `blocked` or `silent`; another is a `400`)) | for an entry whose `identity` includes `called-station-id` ([ADR 0077](adr/0077-devices-behind-a-nas-entry.md)): `devices` behind it by MAC, of every RADIUS server, the latest first: `mac` (`aa:bb:cc:dd:ee:ff`), `state` (`registered`, `blocked` or `new`), `name`, `firstSeen`, `lastSeen`, `lastFrom`, `access`, `accounting`, `accepted`, `rejected`, `refused`, `guests` (its open sessions, with `server.sessions.sql.url`), and during a rotation `secret` (`current` or `previous`) for those heard from since; then the registered and blocked devices never heard from, with `mac`, `state`, `name` and their `guests` if any. `guestsProblem` says why there are no `guests`. `counts` by state and `silent` (no request for an hour), `unknown` (`allow` or `refuse`), `max` and this server's `notListed`, and `rotation` (`since`, `until`) while the previous secret is accepted. `q` finds part of a MAC in any notation, or part of a name; `state` is `registered`, `blocked`, `new` or `silent`; `409` for an entry that does not tell devices apart by MAC |
| `PUT /nas-clients/{name}/devices/{mac}` with `{"name": "lobby-ap-1", "state": "registered"}` | registers (the default) or blocks the device, its MAC in any notation, a name of at most 64 characters without control characters (spaces around it taken off); `200` with it. Applied on this server at once, on the others within `config.sql.poll` |
| `POST /nas-clients/{name}/devices` with `{"devices": {"a4:83:e7:00:11:22": {"name": "lobby-ap-1"}, "f0:9f:c2:41:7a:03": {"state": "blocked"}}}` | registers or blocks several at once, in one transaction (an import); `422` naming each wrong field, or a MAC given twice |
| `DELETE /nas-clients/{name}/devices/{mac}` | neither registered nor blocked any more: a new device again; `404` when it was neither |
| `GET /nas-clients/_unknown` | `unknown`: the recent senders that are no NAS entry of the virtual server they sent to, refused without an answer, the latest first: `address`, `virtualServer`, `kind` (`Access-Request` or `Accounting-Request`), `requests`, `lastSeen`, `nasIdentifier` (as sent, the first 64 bytes); 64 kept per receiving thread on each server, the oldest replaced, every server's listed (a sender seen by several adds up), those not seen for a day removed. `unknownIpv6`: this server's IPv6 packets from unknown senders, counted, not listed. A virtual server's own token sees its own |
| `POST /nas-clients` with `{"name": "branch-17", "settings": {"address": "10.17.0.0/24", "virtual-server": "harbour-guests"}, "generate": "secret"}` | `201` with its `version` and the secrets the server made (`generate`, comma-separated: `"secret, tacacs.key"`), shown this once; `secrets: {"secret": "..."}` sets a value given instead |
| `PUT /nas-clients/{name}` with `If-Match: <version>` and `{"settings": {...}, "secrets": {...}, "generate": "..."}` | `200` with the new `version`; settings are replaced whole, a secret not named is kept, one set to `null` removed; `412` when someone changed it since, `428` without `If-Match` |
| `DELETE /nas-clients/{name}` with `If-Match: <version>` | `204`; its secrets go with it |

Refusals are the virtual servers' API's: `422` with `[{"field": "address", "message": "..."}]` (a secret's field is
`secrets.<key>`), `409` for an entry of the file or a catch-all's name and for a write without a configuration
database, `404`, `400`, `413`, `503` and `500` as above. Every write is logged with who made it and which settings and
secrets changed, never a value.

### Certificates in the configuration database

Server certificates (a chain and its private key) and CAs can be kept in the configuration database
([ADR 0076](adr/0076-certificates-in-the-configuration-database.md)): checked before they are stored, a server
certificate's key sealed under `config.secrets.key-file` (needed to store one) and never returned. A certificate's name
is letters, digits, `.`, `-` and `_`, up to 63 characters.

A TLS setting names one as `db:<name>`: `certificate` and `ca` below `auth.eap.tls.`, `radsec.` (RadSec and DTLS),
`tacacs.tls.` and a home server's `home.<id>.tls.` (our client certificate and the CAs it trusts), in the file or in a
virtual server's settings (`virtual-server.lounge.radsec.certificate = db:lounge`,
`radsec.ca = db:airport-devices`). A server certificate's key comes with it: no `key` setting beside it. A name that is
not stored, of the other kind (a CA where a server certificate is needed), or whose key does not open with
`config.secrets.key-file` refuses the settings that name it; without a configuration database `db:` refuses the start.
Each RADIUS server writes the stored certificates as files in `config.sql.certificates.dir`, readable by its user only,
and loads them like any certificate file: a renewal (`PUT`) is read at the next `reload` check of the settings that use
it, without a restart, and a certificate whose new files do not load keeps the previous one. A certificate a setting
names cannot be deleted.

They are stored, read and renewed through `/certificates` on the management port, with `config.api.token`; a virtual
server's own token reads the certificates its settings name and writes nothing.

| Request | Answer |
|---|---|
| `GET /certificates` | `certificates`: each with `name`, `kind` (`server` or `ca`), `version`, `changedAt`, `changedBy`, `problems` (what refuses it now, such as having expired), `warnings`, `endsAtRoot` and `certificates`: every certificate in it, the first the one shown to devices, with `subject`, `issuer`, `names` (`DNS:radius.example.org`), `keyType`, `keyBits`, `uses` (extended key use OIDs), `ca`, `serial`, `sha256`, `notBefore`, `notAfter`; `usedBy`: the settings that name it, `[{"virtualServer": "lounge", "setting": "radsec.ca"}]` |
| `GET /certificates/{name}` | the same for one, with its `version` also as `ETag` |
| `GET /certificates/_loaded` | `servers`: what every RADIUS server loaded for each TLS context it serves — this one's as it is now, the others' as they last wrote them to the configuration database (when one changes, at least every minute; `stale` after 3 minutes without, `updatedAt`). Each server's `uses`: `use` (`eap`, `radsec` for RadSec and DTLS, `tacacs`, a virtual server's own as `radsec:<name>`), `family`, `virtualServer`, `certificate` and `ca` (a file's path, or `db:<name>`), `key` (for a file, its key's path — never the key; none for a stored certificate, whose key comes with it), `revocation` (`none`, `crl`, `ocsp`), `softFail`, `ocspUrl`, `crlNextUpdate` (the earliest of its CRLs), `loadedAt`, `reloads`, `reloadFailures`, `lastError` and `lastErrorAt` (a change of the files that did not load: the previous certificate is still served), `chain` (what it presents) and `trusted` (the CAs a device's certificate must chain to), each certificate as above. A virtual server's own token sees its own |
| `GET /certificates/{name}/pem` | its certificates as PEM (`application/x-pem-file`), for a device profile; never the key |
| `POST /certificates/_check` with `{"kind": "server", "pem": "...", "key": "..."}` | `storable`, `refusals` and what was read, as above, without storing: for a form that shows it before saving |
| `POST /certificates` with `{"name": "lounge", "kind": "server", "pem": "...", "key": "..."}` (a CA: `"kind": "ca"`, no `key`) | `201` with its `version` (also `ETag`) and what was read |
| `PUT /certificates/{name}` with `If-Match: <version>` and `{"pem": "...", "key": "..."}` | `200`: a renewal, under the same name and of the same kind |
| `DELETE /certificates/{name}` with `If-Match: <version>` | `204` |

A write is refused with `422` and `[{"field": "pem", "message": "..."}]` when the PEM or the key do not parse, the key
is not the certificate's, the chain is out of order (the certificate first, then each issuer), a certificate has
expired or is not valid yet, the extended key use leaves out server authentication, a CA's certificate is not a CA, or
a CA comes with a key; `409` for a name taken, a delete of a certificate a setting names, a server certificate without `config.secrets.key-file` or no
configuration database; `412` for another version; `404`. Warnings do not refuse: no DNS name in the subject
alternative names, the certificate alone when its issuer may be an intermediate, a validity over 398 days (Apple
devices refuse it), an RSA key under 2048 bits, expiry within 30 days. Every write is logged with who made it and the
certificate's subject.

### Proxying and IP pools over the API

What the proxies do and how full the IP pools are (realms, home servers and pools stay in the configuration), and the
day-to-day operations on them ([ADR 0079](adr/0079-operating-proxies-and-pools.md)), on the management port with
`config.api.token`; a virtual server's own token sees what its virtual server uses and changes nothing (`403`).

| Request | Answer |
|---|---|
| `GET /proxy` | `servers`: each RADIUS server's `proxies` — this one's now, the others' as they last wrote them to the configuration database (when one changes, at least every minute; `stale` after 3 minutes without, `updatedAt`). A proxy: `virtualServers` (those using it), `timeoutMillis`, `retries`, `deadAfterMillis`, `statusIntervalMillis`, `inner`, `unknownRealms` (`local` or `reject`) and `localRealms`; `realms` (`name`, `pool` or `discover`, `strip`, `preProxyRemove`, `preProxyAdd`, `postProxyRemove`); `pools` (`name`, `type`: `failover` or `load-balance`, `servers`); `homes` (`name`, `host`, `port`, `transport`, `discovered`, `coa`, `alive`, `drained`, `roundTripMillis` smoothed over requests and Status-Server answers, `lastAnswer`, `counts` since the server started: `requests`, `accepted`, `rejected`, `challenged`, `resent`, `timeouts`, `invalid`); `discovered` (each realm looked up in DNS: `targets` as `host:port`, none when the lookup failed, and `keptSeconds` left in the cache) |
| `GET /loaded` | `servers`: what each RADIUS server has loaded ([ADR 0080](adr/0080-what-each-server-loaded.md)) — this one's now, the others' as they last wrote them to the configuration database (`stale` after 3 minutes): `tacacs` (`path`, `rules`, `sha256`, `loadedAt`, and `refused` with `refusedAt` while the last change did not parse) and `nas` (`entries`, `sha256` over their settings without secrets, `since`); `same`: whether the checksums agree on every server that reports. Only with `config.api.token` itself (a virtual server's token: `403`) |
| `GET /sinks` | the sinks as the cluster keeps them (what `admin sinks` shows): for each its `name`, whether it is `required`, `detached` or being resynced (`resync`), `behindBytes` (the log not yet written by it: the last entry with rows minus its checkpoint) and `caughtUp`, and whether a member holds its lease (`leaseHeld`, `owner`, `leaseUntil`); also `logPosition`. The lag in seconds is the exporter's metric `radiusward_export_lag_seconds`. Read-only, only with `config.api.token` itself; `503` when the cluster does not answer |
| `GET /tacacs/rules` | the TACACS+ rules this server runs, as written ([ADR 0081](adr/0081-tacacs-rules-read-and-checked.md)): `path`, `sha256`, `loadedAt` (and `refused`); `deviceGroups` (`name`, `line`, `members`, the TACACS+ NAS entries it takes in as `devices`), `commandSets` (`name`, `line`, `entries` with `line`, `result`, `pattern` and the line's comment as `note` when it has one), `rules` (`line`, `users`, `devices`, `result`, `commands`, `priv-lvl`, `timeout`, `idletime`) and `devices`: every TACACS+ NAS entry with its `transport`, `virtualServer` and whether `anyonePermitted`. `404` without a rules file; only with `config.api.token` itself |
| `GET /tacacs/rules/file` | the rules file's text as it runs (`text/plain`, its SHA-256 in `X-Rules-Sha256`): a change that was refused is not in it. Only with `config.api.token` itself |
| `POST /tacacs/check` | `{"user": "dave", "device": "access-sw-3", "command": "configure terminal"}` (no command: starting a shell; `"groups": "Helpdesk, NetOps"` instead of the stores' groups): `permitted`, `line`, `reason`, `groupsFrom` (`stores` or `given`), `knownIn` (from the stores: the store that knows the user; missing when none does), `groups`, and `commandSet` and `pattern` that decided, or `priv-lvl` and `timeout` of a shell. Read-only, as the server would decide; `422` for an unknown NAS entry or no user, `503` when the stores do not answer |
| `GET /users/stores` | the writable SQL stores and the directories ([ADR 0083](adr/0083-users-of-an-sql-store-through-the-api.md)): `id` (default's by name, a virtual server's own as `<virtual server>:<name>`), `name`, `writable`, `directory` (an `ldap` store: searched, read-only), `blockIn` (a directory's: the writable store asked before it on every virtual server that asks it, where a user is refused before the directory is), `virtualServers` |
| `GET /users/directory/<store>?q=&limit=`, `GET /users/directory/<store>/<name>` | a directory's people whose login name holds `q` (its `user.filter` with the name as a substring; computers' accounts left out; `limit` 1–500, default 100): `name`, `fullName`, `principal`, `dn`, `groups`, `enabled`; `more` when it has more. Read-only: they are changed in the directory |
| `GET /users/<store>?q=&group=&kind=&limit=&after=&total=` | users in name order (`total=false`: without counting them, faster on a store of many thousands; `kind`: `people`, names that are no MAC address, or `devices`, names that are; empty or `all`: both; anything else 422) (`limit` 1–500, default 100; `after` the `next` of the page before): `total`, `next`, `users` with `name`, `fullName`, `groups` (comma-separated, in order), `password` (`nt`, `bcrypt`, `cleartext`, `other`, `none` — never a hash), `disabled`, `expiration` (`2027-03-31`), `loginTime`, `simultaneousUse`, `poolName`, `replies` (one item a line), `otherChecks` (written by hand, kept), `passwordSetAt`, `created`, `changed`, `version`; `GET /users/stores/<store>/groups` their groups |
| `POST /users/<store>`, `PUT` / `DELETE /users/<store>/<name>` | add (`name`), change or delete one user; `PUT` and `DELETE` with `If-Match: <version>` (412 when it changed meanwhile, 404 when it was deleted; a second add of a name 409, also when two come at once). A device is found by its MAC address in any notation (`AA:BB:…` finds `aabb…`), and a person may not be added under the MAC address of a device there is (409). Fields as `GET` shows them, plus `logsInWith` (`password`; `certificate`: no password kept; `mac`: a device let in by MAC authentication, `Auth-Type := Accept`, its `name` a MAC address in any notation, written in `mac.format`; disabled, it is `Auth-Type := Reject`), `password` or `generatePassword: "true"` (answered once as `password`), `passwordWorksWith` (`peap`: `NT-Password`, `pap`: bcrypt `Crypt-Password`, a password of at most 72 bytes: bcrypt reads no more); without a password, a change keeps the one the user has, and a change to `logsInWith: password` of a user without one (a certificate user, a device) needs one. `expiration` lets the user in until the end of that day. 422 lists every refused field |
| `GET /users/groups/<store>`, `GET` / `POST` / `PUT` / `DELETE /users/groups/<store>/<name>` | a store's groups: `name`, `vlan` (written as `Tunnel-Type`, `Tunnel-Medium-Type` and `Tunnel-Private-Group-Id` together), `loginTime`, `simultaneousUse`, `sessionTimeout` (seconds), `poolName`, `onlyWhen` (conditions, one a line, such as `NAS-Port-Type == Virtual`: the group applies only to requests that match), `replies`, `otherChecks` (written by hand, kept), `members`, `version`. A change keeps the members; a delete takes the group out of every user's groups |
| `GET /pools` | `pools`: each pool of every virtual server's authentication (default's or its own), once per pool database: `name`, `virtualServers`, `ranges` or `prefix` and `length`, `attribute` it sends, `size`, `leaseSeconds`, `whenEmpty` (`reject`, `accept`), `sessions` (`auth.pool.sessions`), and `inUse` — held by a lease or by an open session in `accounting_session` — or `problem` when the pools' database cannot be read |
| `GET /pools/{name}/leases?q=…&virtual-server=…` | `leases` in use, at most 100, in address order, those whose address, user or device contains `q` (case-insensitive): `address`, `user` (the open session's, else the lease's), `device`, `nas`, `virtualServer` (of the session's NAS entry: where `POST /coa/disconnect?user=…&virtual-server=…` ends it) and `since` for an open session, `heldUntil` for a lease waiting for its Accounting-Start; `404` for no such pool, `503` when its database cannot be read |
| `POST /proxy/homes/{name}/drain`, `POST /proxy/homes/{name}/resume` | a home server out of its pools for maintenance, or back: chosen for no new request, its status checks going on (`drained` in each home server of `GET /proxy`); kept in the configuration database (`home_server_drain`), applied here at once, on the other RADIUS servers within `config.sql.poll` and after their restarts. `404` for a home server no proxy has, `409` without a configuration database |
| `POST /pools/{name}/leases/{address}/release` (optionally `?virtual-server=…`) | frees a held lease at once (one given with an Access-Accept whose session has not started); `409` when an open session uses the address (Disconnect ends it, its Stop frees it) or it is free already, `404` for an address the pool does not have |

## NAS entries from a database (server)

[ADR 0046](adr/0046-dynamic-clients.md): a packet from an address no `nas.<name>` entry covers, inside the dynamic
networks, makes the RADIUS server look the address up (that packet is dropped; the NAS sends it again). Configured entries
always win; none is needed.

| Key | Default | Meaning |
|---|---|---|
| `nas.dynamic.enabled` | `false` | look up unknown addresses |
| `nas.dynamic.networks` | — | CIDRs (prefix 8 to 32) whose unknown addresses are looked up; required |
| `nas.dynamic.sql.url` / `.user` / `.password` | — | JDBC connection (driver on the class path; PostgreSQL ships) |
| `nas.dynamic.sql.query` | `SELECT nasname, shortname, secret, type FROM nas WHERE nasname = ?` | gets the address as text; returns name, short name, secret, type (vendor) |
| `nas.dynamic.lifetime` | `1h` | how long a loaded entry is used before it is looked up again |
| `nas.dynamic.negative.ttl` | `1m` | how long an unknown address is not asked for again |
| `nas.dynamic.max` | `10000` | entries held at once |

## RadSec (server)

RADIUS over TLS (RFC 6614, [ADR 0034](adr/0034-radsec.md)): authentication and accounting on one TCP connection,
client certificates required. A connection belongs to the NAS entry of its source address, which must allow it.

| Key | Default | Meaning |
|---|---|---|
| `radsec.enabled` | `false` | accept RadSec connections on `server.listen.host`. With no NAS entry that may use it yet, the server starts all the same and logs a warning: NAS entries a reload or the configuration database adds later are let in as they come. |
| `radsec.port` | `2083` | TCP port |
| `radsec.certificate` / `radsec.key` | — | the server's certificate chain and unencrypted PKCS#8 key, PEM |
| `radsec.ca` | — | CAs (PEM) that NAS client certificates must chain to; required |
| `radsec.versions` | `TLSv1.2, TLSv1.3` | enabled TLS versions |
| `radsec.revocation`, `radsec.crl`, `radsec.ocsp.url`, `radsec.ocsp.timeout`, `radsec.revocation.soft.fail`, `radsec.reload` | as `auth.eap.tls.*` | revocation of client certificates and reload of the files, as for EAP ([ADR 0033](adr/0033-client-certificates.md)) |
| `radsec.connections` | `256` | `default`'s RadSec and plain TCP connections at once; more are closed right after accepting. Each virtual server has a pool of its own (`virtual-server.<name>.radsec.connections`); all together at most 65,535, so every pool is kept for its virtual server. Changes with a restart |
| `radsec.handshake.timeout` | `10s` | a connection that has not finished its TLS handshake by then is closed |
| `radsec.handshake.threads` | `2` | threads that run the TLS and DTLS handshakes' certificate checks and OCSP queries, so a slow OCSP responder delays only the handshakes waiting for it, never the other connections; when all are busy and as many handshakes wait as all connection and association pools have slots, `default`'s and every virtual server's, the next is dropped (`handshake_pool_full`) |
| `radsec.idle.timeout` | `0s` (never) | close a connection without traffic for this long (TCP keep-alive is on regardless) |
| `radsec.session.timeout` | `1h` | how long a TLS session may be resumed on reconnect; also how long a revoked certificate may keep resuming. Sessions are kept per server: the RADIUS server sets `-Djdk.tls.server.enableSessionTicketExtension=false` unless given, because the JDK does not check the age of stateless tickets |
| `nas.<name>.radsec` | `false` | this NAS entry may connect over RadSec |
| `nas.<name>.radsec.secret` | `radsec` | the shared secret inside TLS (RFC 6614 §2.3) |
| `nas.<name>.radsec.identity` | — | a name the client certificate must carry (common name, DNS, e-mail or UPN); unset: any certificate of `radsec.ca` |
| `nas.<name>.address` omitted | | with `radsec = true` and `radsec.identity`: the entry is identified by its certificate alone, from any address (NAT, changing addresses), and never reached over UDP; a connection whose address has no RadSec entry is matched against these by name |

```properties
radsec.enabled     = true
radsec.certificate = /etc/radiusward/tls/radsec.pem
radsec.key         = /etc/radiusward/tls/radsec.key
radsec.ca          = /etc/radiusward/tls/nas-ca.pem
nas.branch-17.address         = 198.51.100.17
nas.branch-17.secret          = ${env:BRANCH17_SECRET}    # still used over UDP
nas.branch-17.radsec          = true
nas.branch-17.radsec.identity = wlc.branch-17.corp.example
```

### Plain TCP

RADIUS over TCP without TLS (RFC 6613, [ADR 0045](adr/0045-radius-over-tcp.md)), for protected networks only; no
certificate needed. A connection belongs to the NAS entry of its source address and uses that entry's secret.

| Key | Default | Meaning |
|---|---|---|
| `radius.tcp.enabled` | `false` | accept RADIUS over TCP on `server.listen.host`. With no NAS entry that may use it yet, the server starts all the same and logs a warning: NAS entries a reload or the configuration database adds later are let in as they come. |
| `radius.tcp.auth.port` | `1812` | TCP port for Access-Requests (and Status-Server) |
| `radius.tcp.acct.port` | `1813` | TCP port for Accounting-Requests (and Status-Server) |
| `nas.<name>.tcp` | `false` | this NAS entry may connect over TCP |

### DTLS

RADIUS over DTLS 1.2 (RFC 7360, [ADR 0038](adr/0038-dtls.md)) on a UDP port, with the RadSec certificate, key, CAs,
revocation and reload (`radsec.certificate`, `radsec.key`, `radsec.ca`, ...) and `radsec.handshake.timeout`. It runs
with or without the TCP listener. One association per NAS address and port; one RADIUS packet per record.

| Key | Default | Meaning |
|---|---|---|
| `radsec.dtls.enabled` | `false` | accept DTLS associations on `server.listen.host`. With no NAS entry that may use it yet, the server starts all the same and logs a warning: NAS entries a reload or the configuration database adds later are let in as they come. |
| `radsec.dtls.port` | `2083` | UDP port |
| `radsec.dtls.associations` | `256` | `default`'s associations at once; a ClientHello beyond is dropped. Each virtual server has a pool of its own (`virtual-server.<name>.dtls.associations`); all together at most 65,535. Changes with a restart |
| `radsec.dtls.idle.timeout` | `15m` | close an association without traffic for this long (`0s`: never) |
| `radsec.dtls.retransmit` | `1s` | first retransmission of an unanswered handshake flight, doubled up to 8 times as long (RFC 6347 §4.2.4) |
| `nas.<name>.dtls` | `false` | this NAS entry may use DTLS |
| `nas.<name>.dtls.secret` | `radius/dtls` | the shared secret inside DTLS (RFC 7360 §2.1) |
| `nas.<name>.dtls.identity` | — | a name the client certificate must carry; unset: any certificate of `radsec.ca` |
| `nas.<name>.address` omitted | | with `dtls = true` and `dtls.identity`: the entry is identified by its certificate alone, as for RadSec |

```properties
radsec.dtls.enabled = true
radsec.certificate  = /etc/radiusward/tls/radsec.pem
radsec.key          = /etc/radiusward/tls/radsec.key
radsec.ca           = /etc/radiusward/tls/nas-ca.pem
nas.ap-cloud.address       = 203.0.113.0/24
nas.ap-cloud.secret        = ${env:AP_CLOUD_SECRET}
nas.ap-cloud.identity      = nas-identifier
nas.ap-cloud.dtls          = true
nas.ap-cloud.dtls.identity = controller.ap-cloud.example
```

## TACACS+ (server)

TACACS+ for device administration ([ADR 0070](adr/0070-tacacs-plus.md); for operators: [tacacs.md](tacacs.md)).
A device is a NAS entry that allows it: over TLS 1.3 (RFC 9887) with a client certificate, or over plain TACACS+
(RFC 8907) with a shared key, which only obfuscates the body and is meant for a protected management network. Each
listener opens only when some device uses it.

**Authentication** (with `server.auth.enabled`) is decided like an Access-Request: the TACACS+ agent writes each login
as one, signed with the device's RADIUS secret, and the workers decide it with the identity stores, credential
verifiers, check items (expiry, login times), reject delay (`auth.reject.delay`) and authentication log RADIUS uses;
it counts in `radiusward_server_access_requests_total`. Access-Accept is PASS, anything else FAIL, with the first
Reply-Message as the server message. The request carries User-Name, User-Password (PAP and the interactive ASCII
login) or CHAP-Password and CHAP-Challenge (CHAP, needs the store's `chap` opt-in) or the MS-CHAP attributes
(MS-CHAPv1 and v2, need `mschap` or an `NT-Password`), NAS-Port-Id and Calling-Station-Id from the device's port and
remote address, and Service-Type Login-User, or Administrative-User for `enable`. A user whose realm is proxied is
proxied like an Access-Request. `enable` to a privilege level is checked against the user `$enab<level>$` of the
stores (`$enab15$` for level 15), the convention of TACACS+ servers. Change-password and SENDAUTH are answered with
FAIL (RFC 8907 §5.4.2). Authentication without `server.auth.enabled` is answered with ERROR. An MS-CHAPv2 PASS carries
no authenticator response (the `S=` string a RADIUS Access-Accept carries in MS-CHAP2-Success): RFC 8907 defines no
place for it, so a device that insists on verifying the server (mutual authentication) fails such a login; use PAP or
MS-CHAPv1 with it, or TACACS+ over TLS, which authenticates the server by its certificate.

PAP, CHAP and MS-CHAP logins must come with header minor version 1 and ASCII logins with 0 (RFC 8907 §5.4.2); a
login with the other is answered with ERROR, whose server message says so (*PAP, CHAP and MS-CHAP logins need TACACS+
minor version 1 (RFC 8907 section 5.4.2)*), and counted as `bad_version`. The log says which device sent it, from
where, the login type and both versions: a WARN at the first such login of a device, then at most one a minute with
the count since, and every one at DEBUG (`TacacsLogins`). Some TACACS+ client libraries send PAP with minor version 0;
such a device logs in with ASCII instead, or after an update of its client.

**Command authorization** (RFC 8907 §6) is decided by the rules file `tacacs.rules`, on workers of its own: who may
start a shell on which devices with which privilege, and which commands they may run there. Without the file,
authorization requests are answered with ERROR, so a device goes on to its next method (its local users, say).
**Accounting** (RFC 8907 §7) goes through the cluster like RADIUS accounting: each record is a `TacacsAccounting`
command in the replicated log, and SUCCESS goes out only after the commit. A record the device sends again, in a new
session or to another RADIUS server, is recognised as a duplicate (by a hash of the device, the record type and the
whole record) and acknowledged without being kept twice; a later WATCHDOG of the same task is a record of its own.
Without a majority the record waits: after `tacacs.auth.timeout` it gets ERROR, so the device sends it again or to
its next server, and a resend after a commit is a duplicate. Records need state version 10 active in the cluster
(ADR 0005, after every member runs a release with it); until then they get ERROR and are not kept. Like RADIUS
accounting, a record gets ERROR while a required sink is over its `max.lag` (`export.sink.<name>.*`): nothing is
acknowledged that the sink cannot keep up with. Committed records are exported to the sinks in every storage mode
([export](operations/export.md)).

```text
# device groups: NAS entry names, * as a wildcard
devices core     core-sw-1 core-sw-2
devices access   access-*

# command sets: patterns (Java regular expressions) over the whole command line, the first that matches decides
commands show-only
    permit  show .*
    permit  ping .*
    deny    .*

# rules: users (names, group:<name> or *, comma-separated), then what they get; the first rule whose users and
# devices match decides, and none matching denies
contractor-1      deny
group:NetOps      devices=core,access  priv-lvl=15  commands=all
group:Helpdesk    devices=access       priv-lvl=1   commands=show-only  timeout=60
alice,bob         devices=lab-r1       priv-lvl=15  commands=all        idletime=15
```

- A shell's start (`service=shell` with an empty `cmd`) is permitted with the rule's `priv-lvl` (0 to 15),
  `timeout` and `idletime` (minutes); a command, with its `cmd-arg`s joined by spaces and a trailing `<cr>` left
  out, is permitted when the rule's command set permits it: `commands=all` permits every command, `none` (the
  default) none. `devices` defaults to every device. Other services than `shell` are denied.
- Groups are the user's groups in the identity stores the device's requests use (SQL `radusergroup`, LDAP and Active
  Directory groups), from the first store that knows the user; their check items do not apply here (they are
  conditions on RADIUS requests). The users file has no groups: name its users in the rule instead. User names match
  exactly, group names ignoring case.
- A store that cannot answer, or no decision within `tacacs.auth.timeout`, gets ERROR. Each decision goes to the
  authentication log (ADR 0058) as `TACACS+ authorization of <command line or shell>: <why>`.
- The file is read again on SIGHUP or `POST /reload` with the rest of the configuration, and when it changes (checked
  every `tacacs.rules.reload.interval`). A file that does not parse stops the RADIUS server at start and fails a
  reload; a change found by the check that does not parse keeps the rules in use and is logged. `radiusward admin
  tacacs-check` says which rule decides a user, device and command.

| Key | Default | Meaning |
|---|---|---|
| `tacacs.enabled` | `false` | accept TACACS+ connections on `server.listen.host`. With no NAS entry that may use it yet, the server starts all the same and logs a warning: NAS entries a reload or the configuration database adds later are let in as they come. |
| `tacacs.tls.port` | `300` | TCP port of TACACS+ over TLS (RFC 9887). Opened when one of `default`'s devices uses TLS, or when set and `default`'s certificate is configured (`tacacs.tls.*`): then devices added later find it open (it changes only with a restart) |
| `tacacs.plain.port` | `49` | TCP port of plain TACACS+. Opened when one of `default`'s devices has a key, or when set, for devices added later |
| `tacacs.tls.certificate` / `tacacs.tls.key` | — | the server's certificate chain and unencrypted PKCS#8 key, PEM; needed when a device uses TLS |
| `tacacs.tls.ca` | — | CAs (PEM) that device certificates must chain to; required when a device uses TLS |
| `tacacs.tls.revocation`, `tacacs.tls.crl`, `tacacs.tls.ocsp.url`, `tacacs.tls.ocsp.timeout`, `tacacs.tls.revocation.soft.fail`, `tacacs.tls.reload` | as `auth.eap.tls.*` | revocation of device certificates and reload of the files, as for EAP and RadSec |
| `tacacs.tls.session.timeout` | `1h` | how long a TLS session may be resumed on reconnect |
| `tacacs.connections` | `256` | `default`'s connections at once; more are closed right after accepting. Each virtual server has a pool of its own (`virtual-server.<name>.tacacs.connections`); all together at most 65,535. Changes with a restart |
| `tacacs.connections.per.device` | `16` | connections one device may hold at once; more are closed (over TLS once the device is known from its certificate) |
| `tacacs.max.body` | `64k` | the longest packet body accepted, from `1k` to `16m`; a longer one closes the connection |
| `tacacs.single.connect` | `true` | a device that asks for single-connection mode (RFC 8907 §4.3) may carry session after session on one connection; otherwise each connection is closed after its session |
| `tacacs.handshake.timeout` | `10s` | a TLS connection that has not finished its handshake by then is closed |
| `tacacs.handshake.threads` | `2` | threads that run the TLS handshakes' certificate checks and OCSP queries, off the TACACS+ thread |
| `tacacs.idle.timeout` | `10m` | close a connection without traffic for this long (`0s`: never) |
| `tacacs.sessions.per.connection` | `8` | authentication sessions open at once on one connection, from 1 to 255; a START beyond is answered with ERROR |
| `tacacs.session.timeout` | `2m` | an interactive login whose user has not typed the name or password asked for by then ends |
| `tacacs.auth.timeout` | `10s` | a login or authorization request the workers have not decided, or an accounting record the cluster has not committed, by then is answered with ERROR |
| `tacacs.accounting.pending` | `256` | accounting records waiting for the cluster's commit at once, from 1 to 65536; beyond, ERROR. A record's command may take 8 KiB; a longer one gets ERROR |
| `tacacs.rules` | none | the authorization rules file (above); none: authorization requests are answered with ERROR |
| `tacacs.rules.reload.interval` | `5s` | how often the rules file is checked for changes; `0s`: never |
| `tacacs.authorization.workers` | `2` | threads that decide authorization requests (they may wait for a directory), from 1 to 64 |
| `tacacs.authorization.pending` | `64` | authorization requests waiting for or with those threads at once, from 1 to 4096; beyond, ERROR |
| `nas.<name>.tacacs` | `false` | this NAS entry may connect over TLS |
| `nas.<name>.tacacs.identity` | — | a name its client certificate must carry (common name, DNS, e-mail or UPN); unset: any certificate of `tacacs.tls.ca` |
| `nas.<name>.tacacs.key` | — | the shared key of plain TACACS+; set, the entry may connect over plain TACACS+ from its address |
| `nas.<name>.address` omitted | | with `tacacs = true` and `tacacs.identity`: the device is identified by its certificate alone, as for RadSec |

Devices come, go and change with a reload, as the NAS entries reached over RadSec, DTLS and TCP do
([Virtual servers](#virtual-servers-server), Reload): a device whose settings changed has its connections closed and
connects again. `default`'s `tacacs.enabled`, ports and `tacacs.connections` change with a restart. SIGHUP and
`POST /reload` also read the rules file again (above).

Ports 300 and 49 are below 1024: on Linux the RADIUS server needs `CAP_NET_BIND_SERVICE` for them (the systemd
drop-in `radiusward-server.service.d/tacacs.conf`), or other ports that a Service, a published port or a NAT rule maps
them to (the Helm chart and Compose listen on 3300 and 4949; [tacacs.md](tacacs.md#ports-on-each-deployment)).

```properties
server.auth.enabled    = true                         # logins decided by the identity stores
tacacs.enabled         = true
tacacs.tls.certificate = /etc/radiusward/tls/tacacs.pem
tacacs.tls.key         = /etc/radiusward/tls/tacacs.key
tacacs.tls.ca          = /etc/radiusward/tls/device-ca.pem
nas.core-sw-1.address         = 10.20.0.11
nas.core-sw-1.secret          = ${env:CORE_SW_1_SECRET}   # RADIUS, as for every NAS entry
nas.core-sw-1.tacacs          = true
nas.core-sw-1.tacacs.identity = core-sw-1.mgmt.example
nas.lab-router.address    = 10.99.0.5
nas.lab-router.secret     = ${env:LAB_SECRET}
nas.lab-router.tacacs.key = ${env:LAB_TACACS_KEY}
```

```text
# users file: a login, and the enable password of level 15
alice     Cleartext-Password := "arctangent"
$enab15$  Cleartext-Password := "enable-secret"
```

## CoA and Disconnect (server)

The RADIUS server changes or ends sessions on their NAS (RFC 5176, [ADR 0036](adr/0036-coa-and-session-identity.md)).
Sessions are found in the replicated state, so any RADIUS server reaches any session.

| Key | Default | Meaning |
|---|---|---|
| `coa.enabled` | `false` | send CoA and Disconnect-Requests |
| `coa.timeout` / `coa.retries` | `2s` / `2` | wait for an ACK or NAK, then send again; after the retries the result is `timeout` |
| `coa.api.token` | — | bearer token of the HTTP API on the management port (`POST /coa/disconnect`, `/coa/update`, `/coa/close`); at least 16 characters, use `${env:...}`; without it there is no API |
| `coa.simultaneous.use` | `reject` | over a user's `Simultaneous-Use`: `reject` the new device, or `disconnect-oldest`: the user's oldest session gets a Disconnect-Request and the new device is let in once the NAS's Accounting-Stop freed the place |
| `coa.simultaneous.use.wait` | `3s` | how long the new device's Access-Request waits for that Stop (keep below the NAS's timeout × retries) |
| `coa.sweep.enabled` | `false` | the store sweep, on one server: users with active sessions looked up again; rejected now → Disconnect, changed reply items → CoA |
| `coa.sweep.interval` / `coa.sweep.rate` | `15m` / `20` | time between sweeps; store lookups per second at most (spare the directory) |
| `coa.sweep.missing` | `keep` | a user no store has any more: `keep` (EAP-TLS devices with a certificate alone are in no store) or `disconnect` |
| `nas.<name>.coa.address` | the entry's address, else the session's NAS-IP-Address | where the NAS's dynamic-authorization server listens (a NAS on RadSec gets the request on its connection instead) |
| `nas.<name>.coa.port` | `3799` | its UDP port |
| `nas.<name>.coa.secret` | `nas.<name>.secret` | its shared secret |

```bash
curl -X POST -H "Authorization: Bearer $RADIUSWARD_COA_API_TOKEN" 'http://server-a:9190/coa/disconnect?user=alice'
curl -X POST -H "Authorization: Bearer $RADIUSWARD_COA_API_TOKEN" 'http://server-a:9190/coa/update?user=alice' \
     --data 'Session-Timeout = 600, Filter-Id = "restricted"'
admin disconnect --server http://server-a:9190 --user alice      # token from RADIUSWARD_COA_API_TOKEN
curl -X POST -H "Authorization: Bearer $RADIUSWARD_COA_API_TOKEN" \
     'http://server-a:9190/coa/disconnect?user=alice&virtual-server=harbour-guests'   # alice of that virtual server
admin disconnect --server http://server-a:9190 --user alice --virtual-server harbour-guests
admin coa --server http://server-a:9190 --user alice --attributes 'Session-Timeout = 600'
curl -X POST -H "Authorization: Bearer $RADIUSWARD_COA_API_TOKEN" \
     'http://server-a:9190/coa/disconnect?session-key=6f1c2a9e-…'   # one session, by session_key from the sink
curl -X POST -H "Authorization: Bearer $RADIUSWARD_COA_API_TOKEN" \
     'http://server-a:9190/coa/close?session-key=6f1c2a9e-…'   # its NAS no longer has it: closed in the cluster (ADR 0082)
```

`?session-key=` reaches one session by the key the sinks store with it (`session_key`), also behind an entry that
tells its devices apart by MAC, where `?nas=&session=` is refused; an unknown or ended key answers `{"sessions":[]}`. Requests are answered side by side, each waiting for its own NAS; at most 512 wait at once, beyond that a `503`
says busy.

## Proxying (server)

Users of some realms are authenticated by other RADIUS servers ([ADR 0037](adr/0037-proxying.md)); needs
`server.auth.enabled`. A user without a configured realm is decided locally.

| Key | Default | Meaning |
|---|---|---|
| `proxy.enabled` | `false` | proxy the configured realms |
| `realm.<id>.name` | `<id>` | the realm (`user@realm`, `REALM\user`), case-insensitive; `*`: every realm no other entry names |
| `realm.<id>.pool` | — | the pool its users go to |
| `realm.<id>.strip` | `false` | send the user name without the realm: what follows the last `@` goes (`a@b@realm` is sent as `a@b`), or, without an `@`, what precedes the first `\` (`REALM\user` as `user`); a name that would be empty is sent as it came; not for EAP: the EAP identity inside keeps the realm, and home servers that check it against User-Name refuse the login |
| `realm.<id>.pre-proxy.remove` | none | standard attributes left out of requests to its home servers ([ADR 0055](adr/0055-proxy-transports-and-rewriting.md)) |
| `realm.<id>.pre-proxy.add` | none | attributes added to those requests, as items: `Operator-Name = "1example.net", Cisco-AVPair += "x=y"` |
| `realm.<id>.post-proxy.remove` | none | standard attributes left out of the home servers' answers to the NAS |
| `pool.<id>.servers` | — | home servers in order |
| `pool.<id>.type` | `failover` | `failover` (the first one alive) or `load-balance` (by device, so an EAP conversation stays on one server) |
| `home.<id>.address` | — | `host[:port]`; without a port, `home.<id>.port` |
| `home.<id>.port` | `2083` over TLS and DTLS, else `1812` | the port when `address` has none |
| `home.<id>.secret` | — (`radsec` over TLS, `radius/dtls` over DTLS) | its shared secret; use `${env:...}`; required over UDP and TCP |
| `home.<id>.transport` | `udp` | `udp`; `tls`: RadSec (port 2083 by default); `tcp`: RADIUS over TCP (1812); `dtls`: RADIUS over DTLS (2083), sent again like UDP ([ADR 0055](adr/0055-proxy-transports-and-rewriting.md)) |
| `home.<id>.tls.certificate` / `home.<id>.tls.key` | — | our client certificate and unencrypted PKCS#8 key (PEM) for RadSec |
| `home.<id>.tls.ca` | — | CAs the home server's certificate must chain to; required with `tls` and `dtls` |
| `home.<id>.tls.name` | the address's host | a name the home server's certificate must carry (and SNI) |
| `realm.<id>.discover` | `false` | find the realm's RadSec home servers in DNS (RFC 7585: NAPTR `aaa+auth:radius.tls.tcp`, SRV, address) instead of a pool |
| `proxy.discovery.tls.ca` / `.certificate` / `.key` | — | CAs discovered servers must chain to (required), our client certificate and key; their certificate must carry the SRV target name |
| `proxy.discovery.ttl` / `proxy.discovery.negative.ttl` | `1h` / `5m` | how long a lookup, or a failed or empty one, is kept |
| `proxy.discovery.dns.server` | the system's | `host:port` of the DNS server to ask |
| `proxy.discovery.secret` | `radsec` | the secret over TLS |
| `proxy.timeout` / `proxy.retries` | `3s` / `2` | wait for an answer, then send again (0 to 10 times); afterwards the NAS gets none and asks again |
| `proxy.unknown.realms` | `local` | `reject`: a User-Name of a realm (`user@realm`, `REALM\user`) no realm entry names and not in `proxy.local.realms` is rejected at once, without asking the identity stores ([ADR 0079](adr/0079-operating-proxies-and-pools.md)); a name without a realm goes to the stores as before. Not with a `*` realm. The reason in the authentication log: `realm not known here` |
| `proxy.local.realms` | none | with `proxy.unknown.realms = reject`: the realms decided here (`example.org, corp.example`), case-insensitive |
| `proxy.dead.after` | `30s` | a home server without any answer for this long while requests wait is skipped |
| `proxy.status.interval` | `10s` | Status-Server probes to every home server; an answer brings a dead one back |
| `proxy.pending` | `1024` | proxied requests in flight |
| `proxy.require.message-authenticator` | `true` | ignore answers without a valid Message-Authenticator (BlastRADIUS) |
| `home.<id>.coa` | `false` | this (UDP) home server may send CoA and Disconnect-Requests for its users: those whose User-Name is of a realm proxied to a pool it is in. They are relayed to the NAS of the user's session (needs `coa.enabled`; [ADR 0043](adr/0043-coa-relay.md)); a request without a User-Name (Error-Cause 402) or for anyone else (501) is refused |
| `proxy.coa.port` | `3799` | where CoA from such home servers is received (on `server.listen.host`) |
| `proxy.inner` | `false` | end PEAP, TTLS and TEAP here and send only the inner credential of a proxied realm's user to its UDP, TCP or RadSec home servers (PAP, CHAP, MS-CHAPv2); their reply attributes become ours ([ADR 0044](adr/0044-inner-tunnel-proxying.md)) |

## Identity stores

RADIUS servers with `server.auth.enabled=true` ([ADR 0021](adr/0021-identity-stores.md)).

| Key | Default | Meaning |
|---|---|---|
| `auth.stores` | — (required) | store names, asked in this order; the first that knows the user decides |
| `auth.store.<name>.type` | — | `file`, `sql`, or the type of a plug-in |
| `auth.store.<name>.chap` | `false` | allow CHAP and EAP-MD5 with this store's `Cleartext-Password` |
| `auth.store.<name>.mschap` | `false` | allow MS-CHAPv1/v2 (also inside PEAP) to derive the NT hash from this store's `Cleartext-Password`; `NT-Password` needs no opt-in ([ADR 0024](adr/0024-ms-chap-and-status-server.md)) |
| `auth.store.<name>.path` | — | `file`: the users file |
| `auth.store.<name>.reload.interval` | `5s` | `file`: how often the file's modification time is checked |
| `auth.store.<name>.url` / `.user` / `.password` | — / empty / empty | `sql`: JDBC URL and credentials |
| `auth.store.<name>.pool` | `server.auth.workers` | `sql`: maximum connections |
| `auth.store.<name>.timeout` | `1500ms` | `sql`: wait for a connection, and query timeout; beyond it the store counts as unavailable |
| `auth.store.<name>.schema` | `radcheck` | `sql`: table layout (only `radcheck` so far) |
| `auth.store.<name>.table.<table>` | the table's name | `sql`: other names for `radcheck`, `radreply`, `radusergroup`, `radgroupcheck`, `radgroupreply` and, when writable, `radiusward_user` (`[schema.]name`) |
| `auth.store.<name>.writable` | `false` | `sql` on PostgreSQL: `/users` may list, add, change and delete its users ([ADR 0083](adr/0083-users-of-an-sql-store-through-the-api.md)); its database user then needs write rights on the five tables and creates `radiusward_user` (username, full name, password set, created, changed, version), `radiusward_group` (groupname, created, changed, version) and the sequence their versions come from, `radiusward_user_version`, when they are missing |
| `auth.store.<name>.mac.format` | `aabbccddeeff` | writable `sql`: how a device's MAC address is written as its name, as the NAS clients send it as User-Name in MAC authentication — `aabbccddeeff`, `AABBCCDDEEFF`, `aa:bb:cc:dd:ee:ff`, `AA:BB:CC:DD:EE:FF`, `aa-bb-cc-dd-ee-ff`, `AA-BB-CC-DD-EE-FF` or `aabb.ccdd.eeff`; `/users` takes a MAC in any of them and writes it so |
| `auth.store.<name>.verifier` | none | the credential verifier that checks users of this store without a password of their own ([ADR 0025](adr/0025-credential-verifiers-and-ldap.md)) |
| `auth.verifiers` | none | credential verifiers by name; `Auth-Type := <name>` sends a user to one |
| `auth.verifier.<name>.type` | — | `ldap` (PAP by binding as the user; settings as the LDAP store's, [stores/ldap](../stores/ldap/README.md)), `netlogon` (MS-CHAPv1/v2 and PAP against Active Directory: `server` or `dns.domain` (+ `dns.server`, `dns.refresh`), `domain`, `machine.account`, `machine.password`, `server.name`, `endpoint.mapper.port`, `netlogon.port`, `strip.realm`, `timeout`, `connections`; a computer account for each RADIUS server; [verifiers/netlogon](../verifiers/netlogon/README.md)), or a plug-in's type |
| `auth.store.<name>.*` for `type = ldap` | | `url`, `tls.ca`, `bind.dn`, `bind.password` (or `bind.anonymous = true`), `base.dn`, `user.filter`, `strip.domain`, `group.attribute`, `group.nested`, `require.groups`, `policy.<id>.group/check/reply`, `check.<attribute>`, `reply.<attribute>`, `timeout`, `pool` ([stores/ldap](../stores/ldap/README.md)) |
| `auth.eap.methods` | `md5` | EAP methods offered, in order of preference: `tls`, `peap`, `ttls`, `teap`, `pwd`, `sim`, `aka`, `aka-prime`, `md5`; a peer may Nak to another listed one ([ADR 0026](adr/0026-eap-framework.md)). EAP-MD5 needs the store's `chap` opt-in |
| `auth.eap.tls.certificate` / `auth.eap.tls.key` | — | the server's certificate chain and its unencrypted PKCS#8 key, PEM ([ADR 0028](adr/0028-eap-tls.md)) |
| `auth.eap.tls.ca` | — | CA certificates (PEM) that client certificates must chain to; required for `tls`, not used by `peap` and `ttls` |
| `auth.eap.tls.versions` | `TLSv1.2, TLSv1.3` | enabled TLS versions |
| `auth.eap.tls.fragment.size` | `1024` | largest TLS payload per EAP message (64–3000) |
| `auth.eap.tls.max.message` | `65536` | largest TLS message a peer may send in fragments |
| `auth.eap.tls.require.user` | `false` | `true`: an EAP-TLS peer must also exist in an identity store; otherwise a valid certificate is enough |
| `auth.eap.tls.identity` | `match` | how a client certificate relates to the EAP identity: `match` (the identity must be its common name, an e-mail, DNS or UPN alternative name; `host/<name>` for Windows machines), `certificate` (the identity is ignored, the certificate's name is the user authorized), `any` (any valid certificate; only for stores without per-user rules) ([ADR 0033](adr/0033-client-certificates.md)) |
| `auth.eap.tls.revocation` | `none` | revocation check of client certificates: `none`, `crl` (from `auth.eap.tls.crl`; every issuer of the chain needs its CRL), `ocsp` (the certificate's responder or `auth.eap.tls.ocsp.url`; CRLs as fallback) |
| `auth.eap.tls.crl` | — | CRL files (PEM or DER), comma-separated; reloaded on change like the certificates |
| `auth.eap.tls.ocsp.url` / `auth.eap.tls.ocsp.timeout` | — / `2s` | an OCSP responder for every certificate instead of the certificate's own; connect and read timeout (unless set as JDK system properties) |
| `auth.eap.tls.revocation.soft.fail` | `false` | `true`: an unknown status (no CRL of the issuer, responder unreachable) passes; a revoked certificate still fails |
| `auth.eap.tls.session.timeout` | `1h` | how long an EAP TLS session may be resumed; PEAP and TTLS then skip their inner method for the user remembered with it, who is authorized again ([ADR 0035](adr/0035-eap-session-resumption.md)). Also how long a revoked certificate or a changed password goes unnoticed for a device that keeps resuming |
| `auth.eap.tls.reload` | `60s` | how often the certificate, key, CA and CRL files are checked for changes; a change that does not load keeps the previous ones; `0s` = never |
| `auth.eap.peap.inner` | `mschapv2` | inner methods PEAP offers, first preferred: `mschapv2`, `gtc` (a password checked like PAP), `tls` (a client certificate; needs `auth.eap.tls.ca`) ([ADR 0031](adr/0031-peap-inner-methods.md)) |
| `auth.eap.peap.crypto.binding` | `optional` | PEAP crypto-binding: `optional` (sent; a peer without support may answer without it, a wrong one fails), `required`, `off`; with a verified binding the keys come from the compound session key ([ADR 0032](adr/0032-peap-crypto-binding.md)) |
| `auth.eap.peap.client.certificate` | `false` | PEAP's TLS handshake requires a client certificate of `auth.eap.tls.ca` (with its revocation settings), in addition to the inner method; needs `auth.eap.tls.ca` ([ADR 0039](adr/0039-peap-alignment.md)). PEAP is offered as version 0 only; a peer answering PEAP or TTLS with a higher version is rejected |
| `auth.eap.ttls.inner` | `mschapv2, gtc, md5` | EAP methods TTLS offers when the client starts EAP inside the tunnel, first preferred; a Nak picks another listed one. TTLS also accepts PAP, CHAP (stores with `chap = true`), MS-CHAPv1 and MS-CHAPv2 without EAP ([ADR 0040](adr/0040-ttls-inner-methods.md)) |
| `auth.eap.teap.inner` | `mschapv2, gtc, md5` | TEAP's inner methods, first preferred: `mschapv2`, `gtc`, `md5`, `tls` (a client certificate of `auth.eap.tls.ca`), `basic` (Basic-Password-Auth, checked like PAP; a peer's NAK falls back to the EAP methods) ([ADR 0041](adr/0041-teap.md)) |
| `auth.eap.teap.identity` | — (any, one round) | identity types asked for in turn and chained in one tunnel: `user`, `machine`, `machine, user` or `user, machine`; the user (else the machine) is the authenticated identity |
| `auth.eap.teap.authority.id` | `radiusward` | TEAP's Authority-ID (sent in the Start) |
| `auth.eap.pwd.server.id` | `radiusward` | EAP-pwd's server identity (method `pwd`, group 19; needs the cleartext of a store that allows it, or an NT-Password) ([ADR 0042](adr/0042-eap-pwd.md)) |
| `auth.eap.aka-prime.network.name` | `WLAN` | EAP-AKA′'s network name (AT_KDF_INPUT), bound into its keys; SIM subscribers are store entries named by IMSI with `SIM-Ki` and `SIM-OPc` (or `SIM-OP`), optional `SIM-AMF` and `SIM-SQN` (also `EAP-Sim-*` names); EAP-SIM also takes three stored triplets (`EAP-Sim-Rand1…3`, `EAP-Sim-SRES1…3`, `EAP-Sim-KC1…3`); the cluster keeps the sequence numbers ([ADR 0061](adr/0061-eap-sim-aka.md)) |
| `auth.eap.sim.pseudonym.keys` | none | `<id>:<32 hex digits>`, comma-separated, the first one current: EAP-SIM/AKA/AKA′ pseudonyms are the IMSI encrypted with AES-GCM under it, any listed key decrypts (rotation); without keys no pseudonyms ([ADR 0061](adr/0061-eap-sim-aka.md)) |
| `auth.eap.sim.reauth.lifetime` / `.max` / `.sessions` | `1h` / `16` / `100000` | fast re-authentication: how long kept keys last from the full authentication, how many re-authentications in a row, how many kept at once per RADIUS server; `0s` = off |
| `auth.eap.timeout` | `30s` | how long a conversation waits for the peer's next response |
| `auth.eap.conversations` | `10000` | EAP conversations held at once; beyond it new rounds are not answered |
| `auth.cache.ttl` / `auth.cache.max` | `5s` / `100000` | per-worker caches of look-ups, successful slow-hash checks and encoded reply items (each bounded by `max`) |
| `auth.bcrypt.max.cost` | `14` | highest bcrypt cost verified (4–31); a stored hash above it is rejected rather than tying up a worker (cost 14 ≈ 1 s of CPU) |
| `auth.time.zone` | the system's | zone of `Login-Time` windows, counter periods and `Expiration` dates without a zone ([ADR 0049](adr/0049-time-and-usage-limits.md)) |
| `auth.counters` | none | usage counters by name; a user whose check items hold a counter's `check` item is limited by it |
| `auth.counter.<name>.check` | — | the check item with the user's limit (seconds or octets), e.g. `Max-Daily-Session` |
| `auth.counter.<name>.kind` / `.reset` | `time` / `daily` | `time` or `octets`; `daily`, `weekly` (from Monday), `monthly`, `never` |
| `auth.counter.<name>.query` | over `accounting_session` | SQL with the parameters user name, period start and, if it takes a third, the virtual server's name, returning the usage; the default reads the PostgreSQL sink's table and counts each virtual server's users apart (ADR 0074), rows without a `virtual_server` as `default`'s |
| `auth.counter.<name>.reply` | none | `octets`: a reply attribute that gets the octets left |
| `auth.counter.first.query` | first session in `accounting_session` | SQL with the parameters user name and, if it takes a second, the virtual server's name, returning the first login time for `Expire-After := <seconds>` ([ADR 0060](adr/0060-expire-after.md)); uses the counters' connection, which works without `auth.counters` |
| `auth.counter.sql.url` / `.user` / `.password` | — / empty / empty | JDBC connection of the counters; unreachable = no answer |
| `auth.pools` | none | IPv4 address pools by name; `Pool-Name := <pool>` in a user's or group's check items gives a `Framed-IP-Address` ([ADR 0050](adr/0050-ip-pools.md)) |
| `auth.pool.<name>.prefix` / `.length` / `.attribute` | — / `64` / `Delegated-IPv6-Prefix` | an IPv6 pool instead of `range`: the prefixes of `length` within `prefix` (65 536 at most), returned in `Delegated-IPv6-Prefix`, `Framed-IPv6-Prefix` or `Framed-IPv6-Address` (length 128) ([ADR 0059](adr/0059-ipv6-pools.md)); `Pool-Name` may name several pools, comma-separated |
| `auth.pool.<name>.range` | — | ranges (`10.0.0.10-10.0.0.250`), CIDRs (network and broadcast left out) or addresses, comma-separated; 65 536 addresses at most. A smaller range removes the addresses taken out of the pool's table at the next reload: they are never handed out again; one in use stays with its session (ADR 0079) |
| `auth.pool.<name>.lease` | `5m` | how long an address stays taken without an open exported session (until the Accounting-Start reaches PostgreSQL) |
| `auth.pool.<name>.exhausted` | `reject` | an empty pool: `reject`, or `accept` without an address |
| `auth.pool.sessions` | `true` | an address of an open session in `accounting_session` is taken; `false`: the lease alone (no PostgreSQL sink) |
| `auth.pool.sql.url` / `.user` / `.password` | — / empty / empty | JDBC connection of the pools; the RADIUS server creates and fills `ip_pool`; unreachable = no answer. A virtual server's own pools use `default`'s unless it sets its own |
| `auth.rules` | none | a rules file applied to Access-Accepts: `if <conditions> { reply … / remove … / reject / stop }` ([ADR 0051](adr/0051-rules.md)); a file that does not parse stops the RADIUS server |
| `auth.rules.reload.interval` | `5s` | how often the rules file is checked for changes; a broken change keeps the previous rules; `0s` = never |
| `auth.totp.mode` | `challenge` | users with `TOTP-Secret := <base32>` need a code ([ADR 0053](adr/0053-totp.md)): `challenge` (Access-Challenge after the right password; the code comes with the State) or `append` (the code follows the password); over TACACS+ the interactive login is asked for the code ([tacacs.md](tacacs.md#one-time-codes)) |
| `auth.totp.digits` / `auth.totp.window` | `6` / `1` | code length (6 or 8); 30-second steps of clock drift accepted either way (0–10) |
| `auth.totp.timeout` / `auth.totp.prompt` | `60s` / `Enter the code from your authenticator app` | how long a challenge waits; its Reply-Message |
| `auth.cui.key` / `auth.cui.mode` | — / `requested` | Chargeable-User-Identity (RFC 4372) for Access-Accepts: an HMAC pseudonym of the user per Operator-Name, at least 16 characters of key; `requested` (the NAS sent the attribute) or `always` ([ADR 0056](adr/0056-chargeable-user-identity.md)) |
| `auth.reject.delay` | `1s` | Access-Rejects decided here are held back this long (0s–5s), without blocking a worker ([ADR 0057](adr/0057-reject-delay.md)) |
| `auth.log.dir` | — | daily `auth-YYYY-MM-DD.jsonl` files with every accept and reject and its cause ([ADR 0058](adr/0058-authentication-log.md)); TACACS+ lines add `"protocol":"tacacs"` and, for an authorization, its `command` (`shell` for a shell's start), under the device's virtual server; every line its `method` and `nasPortType` when known, the `store` that found the user and its `groups`, an accept the `replySummary` (VLAN, Session-Timeout, Filter-Id, speed, IP address) and `oneTimeCode` (whether a TOTP code was given); an EAP conversation the device abandons (it stops answering until `auth.eap.timeout`) is a reject saying where it stopped (`abandoned in the TLS handshake …`), logged within a second after it expires while EAP requests come in, also when its device comes back too late or a full table makes room |
| `auth.log.sql.url` / `.user` / `.password` / `.table` | — / empty / empty / `auth_log` | the same into PostgreSQL; the table is created if missing, with an index on `authdate` and one by user and time, which is built in the background on a log that is already long; a `virtual_server` column added to one from before virtual servers (its rows `default`); `protocol` (`radius` or `tacacs`) and `command` (a TACACS+ authorization's command line) likewise, older rows `radius`; `server_id` (the `server.id` that answered), `method` (`PAP`, `CHAP`, `MS-CHAPv2`, `PEAP`, `EAP-TLS`, `EAP-TTLS`, …) and `nas_port_type` (`Wireless-802.11`, `Ethernet`, …), `store`, `groups`, `reply_summary` (`VLAN 120 · Session-Timeout 28800 s · Speed 10 Mbit/s down, 2 Mbit/s up`; none for a TACACS+ login), `one_time_code`, `nas_port_id` (the switch port) and `called_station_id` (the access point's MAC and SSID), and an index on `authdate` |
| `auth.log.queue` | `10000` | entries waiting to be written; beyond it they are dropped and counted |
| `reload.api.token` | — | bearer token of `POST /reload` on the management port, which reloads the configuration files like SIGHUP ([ADR 0054](adr/0054-config-reload.md)); at least 16 characters. It answers `200` with what changed, `400` with the reason when the configuration is refused (nothing changes then), `401` without the token |
| `trace.users` / `trace.nas` / `trace.stations` | none | Access-Requests, and TACACS+ logins and authorizations, of these users, NAS entries or Calling-Station-Ids (a TACACS+ device's remote address) are logged with their decision steps to `io.radiusward.trace` ([ADR 0052](adr/0052-request-traces.md)); secrets are hidden |
| `trace.api.token` | — | bearer token of `POST/GET/DELETE /trace` on the management port (temporary conditions, up to 24 h); at least 16 characters. `POST /trace?user=…&for=1h&by=<who>&reason=<why>` answers each condition with an `id`; `DELETE /trace/<id>` stops one, `DELETE /trace` every one from the API |
| `trace.max.per.second` | `50` | traced requests a second this server keeps at most: a condition that matches a busy NAS traces a sample; `GET /trace` says how many were left out (`capped`); a later round of an EAP conversation traced from its start is kept past it, so the conversation has no gap |
| `trace.retention` | `7d` | with `auth.log.sql.url`, each trace is also kept in the table `auth.log.sql.trace.table` (`auth_trace`; an EAP login's rounds share its `conversation`, numbered by `round`; `protocol` `radius` or `tacacs`: TACACS+ logins and command authorizations are traced by the same conditions), beside the authentication log, and removed after this (at least `1h`) |
| `auth.plugins.dir` | `/opt/radiusward/plugins` | jars with further `IdentityStoreProvider`s |
| `nas.<name>.auth.stores` | all of `auth.stores` | the stores asked for this NAS entry, in order |
| `nas.<name>.reply.vendors` | from `nas.<name>.vendor` | vendors whose attributes this entry's Access-Accepts carry (dictionary vendor names, `all`, `none`); standard attributes are always sent ([ADR 0022](adr/0022-reply-attributes.md)). Without it: the vendor of `nas.<name>.vendor` if it names a dictionary vendor (`juniper` also gets `Unisphere`), else everything |

## Export

Cluster members; every member gets the same keys ([export.md](operations/export.md)).

| Key | Default | Meaning |
|---|---|---|
| `export.sinks` | — (none) | comma-separated sink names; empty disables the exporter |
| `export.lease.timeout` | `10s` | how long a sink's lease lasts without renewal (renewed every third of it) |
| `export.plugins.dir` | `/opt/radiusward/plugins` | jars with further sink types |
| `sink.<name>.type` | — (required) | `postgres`, `file`, `radius` (accounting of proxied realms to their home servers, [export.md](operations/export.md)), or a plug-in's type |
| `sink.<name>.required` | `true` | a required sink holds the log and can block ACKs |
| `sink.<name>.max.lag` | `4h` | lag limit by time (from the first unexported entry) |
| `sink.<name>.max.lag.bytes` | `0` (off) | lag limit by log bytes |
| `sink.<name>.on.max.lag` | `block` if required, else `detach` | `block`: stop acknowledging new accounting; `detach`: release the log, alert |
| `sink.<name>.batch.rows` / `batch.linger` | `5000` / `200ms` | batch size and wait |
| `sink.<name>.mode` | `sessions` | `sessions` (one row per session) or `sessions+events` (plus history); TACACS+ accounting records are exported in both (ADR 0070) |

PostgreSQL (`type=postgres`): `url` (required), `user`, `password`, `attributes` (`json` \| `raw` \| `none`,
default `json`), `schema.manage` (`auto` \| `validate` \| `none`), `events.retention` (default `90d`, `0` keeps
all), `sessions.retention` (closed sessions, default `0`: keep), `tacacs.retention` (TACACS+ records, default `90d`,
`0` keeps all), `radacct.view` (`false`),
`connect.timeout.seconds` (`5`), `socket.timeout.seconds` (`120`). Plug-in settings are read from the files
(environment variables override keys that are present there).

File (`type=file`): `dir` (required), `mode`, `max.file.size` (`256m`).

Kafka (`type=kafka`, [the sink's page](sinks/kafka.md)): `bootstrap.servers` (required), `mode`, `topic.sessions`
(`radiusward.sessions`), `topic.events` (`radiusward.events`), `topic.tacacs` (`radiusward.tacacs`), `topic.checkpoints` (`radiusward.checkpoints`, compacted, one
partition), `transactional.id` (`radiusward-<sink>`), `transactions` (`true`; `false` keeps no position of its own),
`create.topics` (`false`) with `partitions` and `replication.factor` (the brokers' defaults), `kafka.*` (any Kafka
client setting except those the sink manages, e.g. `kafka.security.protocol`, `kafka.compression.type`;
`kafka.buffer.memory` default `8388608`).

## NAS clients (server)

| Key | Default | Meaning |
|---|---|---|
| `nas.<name>.address` | — | IPv4 or IPv6 address or CIDR range of the NAS (IPv6 needs `server.listen.host = ::`; [ADR 0047](adr/0047-ipv6-nas.md)) |
| `nas.<name>.secret` | — | shared secret; use `${env:...}` |
| `nas.<name>.vendor` | `default` | vendor profile; a dictionary vendor name (`cisco`, `mikrotik`, …) also limits the vendor attributes in Access-Accepts (`reply.vendors`) |
| `nas.<name>.message-authenticator` | `optional` | `required` \| `optional` \| `off` |
| `nas.<name>.id` | FNV-1a hash of the name | identity used in event keys — must be identical on every RADIUS server |
| `nas.<name>.access.message-authenticator` | `required` | Message-Authenticator on Access-Requests: `required` \| `optional` \| `off` (BlastRADIUS, CVE-2024-3596; always required with EAP) |
| `nas.<name>.idle.timeout` | cluster's `service.idle.timeout` | close a session of this NAS without an event for this long (lost Stop): about 3 × the NAS's interim interval, e.g. `15m` for 5-minute interims. Whole minutes, 1m–65535m; the latest event of a session sets it |
| `nas.<name>.identity` | `source-ip` | devices behind this entry (NAT, cloud Wi-Fi): `nas-identifier`, `called-station-id`, `nas-ip-address`, or a list (first present wins); required for `0.0.0.0/0`. Must be identical on every RADIUS server |
| `nas.<name>.devices.unknown` | `allow` | for an entry whose `identity` includes `called-station-id` ([ADR 0077](adr/0077-devices-behind-a-nas-entry.md)): `refuse` answers nothing to a device whose MAC is not registered through `/nas-clients/{name}/devices`, as to an unknown address; a blocked MAC is refused either way. A request without a MAC in Called-Station-Id (often an Interim or Stop) is not refused: the entry's secret verified it. Counted as `device_refused` |
| `nas.<name>.secret.previous` / `nas.<name>.secret.previous.until` | — | the secret before a [rotation](#rotating-a-shared-secret) and the time until which it is still accepted (ISO-8601, `2026-12-16T10:40:00Z`); both or neither |
| `nas.<name>.udp` | `true` | `false`: not reached over RADIUS over UDP — a request from its address on a UDP port is as one from an unknown address (silence) — but over its other transports (`tcp`, `radsec`, `dtls`, `tacacs`, `tacacs.key`), one of which it then needs; its `secret` is then needed only for plain TCP |
| `nas.<name>.virtual-server` | `default` | the [virtual server](#virtual-servers-server) the entry belongs to: it is found only among that virtual server's entries, on its ports and RadSec, TCP, DTLS and TACACS+ listeners |

### Rotating a shared secret

A new secret for an entry with many devices (a catch-all behind NAT, a fleet of switches) would cut off every device
not yet changed. Keep the old one for an overlap instead ([ADR 0074](adr/0074-virtual-servers.md), V2c):

```properties
nas.lobby-aps.secret                = ${env:LOBBY_SECRET}            # the new one
nas.lobby-aps.secret.previous       = ${env:LOBBY_SECRET_PREVIOUS}   # the old one, until:
nas.lobby-aps.secret.previous.until = 2026-12-16T10:40:00Z
```

Reload (`POST /reload` or SIGHUP). Until that time a request that fails with the new secret is checked with the old
one; if it verifies, it is decided and answered with the secret it came with (its PAP password decrypted, its reply
signed). After that time only the new secret works; remove the two keys at the next change. `/state` (`rotations`)
and `radiusward_server_rotation_requests_total{nas, secret}` count the requests with each secret since the reload,
so you see when the last device moved. An Access-Request can only be told apart by its Message-Authenticator, which
is required by default (`access.message-authenticator`); without one it is checked with the new secret.

**Devices behind NAT** ([ADR 0019](adr/0019-nas-device-identity.md)). When many access points reach the RADIUS servers
through one address, set `identity` so their sessions stay apart and an Accounting-On stops only the rebooted
device's sessions:

```properties
nas.meraki.address  = 203.0.113.10        # the site's NAT address; one entry per fleet or site
nas.meraki.secret   = ${env:MERAKI_SECRET}
nas.meraki.identity = nas-ip-address      # the attribute these devices send in EVERY accounting packet
nas.meraki.message-authenticator = required
```

From the (synthetic) vendor fixtures — confirm with a capture of your own devices:

| Devices | `identity` | Why |
|---|---|---|
| Aruba Instant / controller | `called-station-id` | the AP MAC in every packet (no separators) |
| Ubiquiti UniFi | `nas-identifier` | the AP MAC |
| Open-Mesh | `called-station-id` | NAS-Identifier is sent empty |
| Meraki | `nas-ip-address` (one entry per site address) | no NAS-Identifier; Called-Station-Id (BSSID) only in the Start |
| MikroTik hotspot | `nas-identifier` | Called-Station-Id is the hotspot server name |
| Ruckus | `nas-ip-address` | NAS-Identifier only in the Start |

Pick the attribute the devices send in every Start, Interim and Stop: a session whose packets resolve to different
attributes splits (watch `identity_fallback`). Check with a capture (`radclient decode`). A private NAS-IP-Address
can repeat across sites — one entry per site address, or NAS-Identifier. Changing `identity` changes session keys:
active sessions continue as new ones, the old ones end by the idle timeout.

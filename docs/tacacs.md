# TACACS+ for device administration

radiusward speaks TACACS+ (RFC 8907) next to RADIUS, for logging in to network devices: switches, routers and
firewalls ask it who may log in, which commands a user may run, and they send it an accounting record of what was
done. Design and decisions: [ADR 0070](adr/0070-tacacs-plus.md); every setting:
[configuration.md](configuration.md#tacacs-server).

- **Authentication**: PAP, CHAP, MS-CHAPv1/v2 and the interactive ASCII login, and `enable` to a privilege level.
  Decided by the same identity stores, verifiers and check items as RADIUS logins: a TACACS+ login is an
  Access-Request inside the RADIUS server. Users with a one-time code as a second factor log in too
  ([below](#one-time-codes)).
- **Authorization**: a rules file says who may start a shell on which devices, at which privilege, and which
  commands they may run there.
- **Accounting**: each record is committed by the cluster before the device gets SUCCESS, like RADIUS accounting; a
  record the device sends again is kept once. Records are exported to every sink in every storage mode: they are the
  audit trail.

## Transports

| | TACACS+ over TLS 1.3 (RFC 9887) | plain TACACS+ (RFC 8907) |
|---|---|---|
| Port | 300/tcp | 49/tcp |
| The device proves itself | with a client certificate of `tacacs.tls.ca` | by its address and the shared key |
| Protection | TLS 1.3: encrypted, the server authenticated by its certificate | the key only obfuscates the body (MD5-based); no integrity of the header, no server authentication |
| NAS entry | `nas.<name>.tacacs = true` (and `tacacs.identity` for a name its certificate must carry) | `nas.<name>.tacacs.key` |

Use TLS where the devices support it. Plain TACACS+ belongs on a protected management network: anyone who can read
the traffic and knows or guesses a weak key reads the passwords. A device may be allowed both ways while it moves to
TLS. Each listener opens only when some device uses it.

A TACACS+ device is a NAS entry with a RADIUS secret like any other: the RADIUS server signs the internal
Access-Request of its logins with it.

A [virtual server](configuration.md#virtual-servers-server) may have TACACS+ ports of its own
(`virtual-server.<name>.tacacs.tls.port`, `.tacacs.plain.port`) with `default`'s certificate and CA, or its own (`virtual-server.<name>.tacacs.tls.*`): its devices
(`nas.<name>.virtual-server`) connect there, are found only among its entries, and log in with its identity stores.
The rules file is shared and names devices.

## Ports on each deployment

Ports 300 and 49 are below 1024, and radiusward runs as an unprivileged user everywhere:

| Deployment | How |
|---|---|
| Kubernetes (Helm) | the container listens on 3300 and 4949; each RADIUS server's Service publishes 300 and 49 (`server.tacacs.*`). No capability, no sysctl: it works under the restricted Pod Security Standard |
| Docker Compose | [`compose.tacacs.yaml`](../deploy/compose/compose.tacacs.yaml): the containers listen on 4949, the host's port 49 (server-a) and 1049 (server-b) lead to them |
| systemd | the drop-in [`radiusward-server.service.d/tacacs.conf`](../deploy/systemd/radiusward-server.service.d/tacacs.conf) grants `CAP_NET_BIND_SERVICE` and nothing else; install it only on RADIUS servers that serve TACACS+ |

Plain TACACS+ identifies a device by its source address: keep it through load balancers and NAT, as for RADIUS
(`externalTrafficPolicy: Local` on Kubernetes, the default of the chart). Over TLS the certificate identifies it.

## Kubernetes

```yaml
server:
  auth:
    enabled: true                     # logins need an identity store
    stores: [...]
  nas:
    - name: core-switches
      address: 10.30.0.0/24
      existingSecret: core-switches   # the RADIUS secret
      tacacs: true                    # over TLS, with a certificate of the CA below
      tacacsIdentity: core-sw-1.mgmt.example
    - name: lab
      address: 10.99.0.0/24
      secret: change-me
      tacacsKey: change-me-too        # plain TACACS+; or tacacsKeyExistingSecret / tacacsKeyExistingSecretKey
  tacacs:
    enabled: true
    tls:
      existingSecret: tacacs-tls      # tls.crt, tls.key and ca.crt, the CA the devices' certificates chain to
    rules: |
      devices core core-switches
      group:NetOps  devices=core  priv-lvl=15  commands=all
```

The rules live in a ConfigMap of their own, mounted as a directory: a change reaches the running RADIUS servers, which
read the file again, without a restart (`existingRulesConfigMap` for one managed elsewhere). Every other change of
`server.tacacs` or a NAS entry restarts the RADIUS servers one at a time, as for the rest of their configuration.

## Docker Compose

```bash
docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.tacacs.yaml up -d --wait
docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.tacacs.yaml run --rm tools \
    tacacs login --server server-a:4949 --key tac_plus_key --user alice --password secret     # PASS (Hello, alice)
docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.tacacs.yaml run --rm tools \
    tacacs author --server server-a:4949 --key tac_plus_key --user alice --arg service=shell --arg cmd=   # PASS_ADD priv-lvl=15
```

The overlay allows the compose NAS entry plain TACACS+ with the key `$TACACS_KEY` (default `tac_plus_key`) and reads
[`config/tacacs.rules`](../deploy/compose/config/tacacs.rules). Accounting records end up in PostgreSQL's
`tacacs_accounting`. A device outside the compose network keeps its own address through the published port on Linux:
give it a NAS entry of its own.

## systemd

```bash
sudo install -D -m 0644 deploy/systemd/radiusward-server.service.d/tacacs.conf \
     /etc/systemd/system/radiusward-server.service.d/tacacs.conf
sudo systemctl daemon-reload && sudo systemctl restart radiusward-server
```

Then the TACACS+ settings in `/etc/radiusward/server.properties` ([configuration.md](configuration.md#tacacs-server)).
`SystemdFailoverIT` checks the drop-in nightly: a RADIUS server whose user may not bind ports below 1024 opens port
49 with it.

## The rules file

```text
devices core     core-sw-1 core-sw-2         # device groups: NAS entry names, * as a wildcard
devices access   access-*

commands show-only                          # command sets: the first pattern that matches decides
    permit  show .*
    permit  ping .*
    deny    .*

contractor-1      deny                      # rules: the first whose users and devices match decides
group:NetOps      devices=core,access  priv-lvl=15  commands=all
group:Helpdesk    devices=access       priv-lvl=1   commands=show-only  timeout=60
```

Groups come from the identity stores (SQL `radusergroup`, LDAP and Active Directory groups). The syntax in full:
[configuration.md](configuration.md#tacacs-server). Before changing the file, ask which rule decides — here with the admin tool, or through the management API
(`POST /tacacs/check`, which looks the user's groups up in the stores; [ADR 0081](adr/0081-tacacs-rules-read-and-checked.md)):

```bash
radiusward admin tacacs-check --rules /etc/radiusward/tacacs.rules --user dave --groups Helpdesk \
    --device access-1 --command 'configure terminal'      # DENY denied by show-only of line 16
```

`enable` to level 15 is checked against the user `$enab15$` of the identity stores, the convention of TACACS+ servers.

## Accounting

A record is answered SUCCESS only after the cluster committed it. A device that gets ERROR (no majority within
`tacacs.auth.timeout`, a required sink over its lag, state version 10 not active yet) sends it again or to its next
server; a record sent again, in a new session or to another RADIUS server, is recognised and kept once. The sinks
write them in every storage mode: PostgreSQL `tacacs_accounting` (kept for `tacacs.retention`, 90 days by default),
`{"type":"tacacs",…}` lines in the file sink, the Kafka topic `radiusward.tacacs`
([operations/export.md](operations/export.md)). Each record names the
[virtual server](configuration.md#virtual-servers-server) whose listener its device reached: the column
`virtual_server` (`default` for `default`'s and for records from before RADIUS servers named it), and
`"virtual_server"` in the JSON, left out for `default`. A virtual server's TACACS+ listener over TLS can present a
certificate of its own (`virtual-server.<name>.tacacs.tls.*`).

To check a deployment end to end, send a load and compare what was acknowledged with the export:

```bash
radclient tacacs load --server server-a:49 --key ... --tasks 1000 --rate 100 --ack-log tacacs-acks.csv
radiusward admin verify-export --jdbc-url jdbc:postgresql://db/radius --tacacs-ack-log tacacs-acks.csv --nas-id 1001
```

## One-time codes

A user with `TOTP-Secret` in an identity store needs a code from an authenticator app after the password
([ADR 0053](adr/0053-totp.md), `auth.totp.*` in [configuration.md](configuration.md)), on TACACS+ as on RADIUS:

| `auth.totp.mode` | Interactive (ASCII) login | PAP | CHAP, MS-CHAP |
|---|---|---|---|
| `challenge` (default) | after the right password the device is asked for data (GETDATA, not echoed) with `auth.totp.prompt` as the message; the code the user types is checked, then PASS or FAIL | FAIL: a single-round login cannot be asked for more; its message says to log in interactively or append the code | FAIL |
| `append` | the code typed after the password | the code after the password | FAIL |

Most devices log administrators in with the interactive login and show the prompt as it comes, so `challenge` needs
nothing on the device. A wrong password is never asked for a code, and a code is accepted once per user. Both rounds of
a login stay on one connection, so they reach the same RADIUS server as a challenge must.

```bash
radclient tacacs login --server 127.0.0.1:49 --key tac_plus_key --user bob --password secret \
               --method ascii --code 123456
```

## Monitoring and troubleshooting

The **radiusward · TACACS+** dashboard and four alert rules ([monitoring.md](operations/monitoring.md)) cover
connections, logins, authorizations and accounting; `radiusward_server_tacacs_total{transport,result}` counts every
outcome.

| What you see | Likely reason |
|---|---|
| `malformed` on plain TACACS+ | the device's key differs from `nas.<name>.tacacs.key` |
| `nas_refused` | no NAS entry for the device's address or certificate, or the entry does not allow this transport |
| `bad_version`, a login answered ERROR | the device sends PAP, CHAP or MS-CHAP with header minor version 0 (RFC 8907 section 5.4.2 requires 1); the ERROR's message says so, and the log names the device. Update the device's TACACS+ client, or use the ASCII login |
| `auth_timeouts` | slow identity stores (logins, authorizations), or no majority in the cluster (accounting) |
| `accounting_unsupported` | state version 10 is not active: a member still runs a release without TACACS+ |
| authorization ERROR | no rules file (`tacacs.rules`), or a store that cannot say a user's groups |
| an admin let in by one server and refused by another | the servers run different rules files: `GET /loaded` on the management port lists each server's rule count, SHA-256 and load time, says whether they are the same, and shows a change a server refused with its line ([ADR 0080](adr/0080-what-each-server-loaded.md)) |

Every login is also in the authentication log, and every authorization decision with the rule that made it.

## Tests that prove it

Interop with two independent clients over TLS and plain (`TacacsInteropIT`); the leader killed under accounting load
and every acknowledged record exported once (`TacacsFailoverIT`, nightly); records refused without a majority, sent
again and kept once (`TacacsAccountingIT`); the minor-version rule, every login method, one-time codes in both modes
(`TacacsAuthenticationIT`) and the rules
([testing strategy](testing/strategy.md)).

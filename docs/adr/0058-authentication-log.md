# ADR 0058: Authentication log

Status: Accepted (2026-11-10). Phase 5, work package 5.34 ([plans/phase-5-auth.md](../plans/phase-5-auth.md)).

## Context
Help desks and audits ask "when did this user last log in, and why was it refused?". Traces
([ADR 0052](0052-request-traces.md)) cover chosen users for a while; counters have no names. Other servers log every
decision (`radpostauth`, auth log files).

## Decision
- **`auth.log.dir`**: daily JSON-lines files `auth-YYYY-MM-DD.jsonl` (UTC days), one line per decision:
  `time`, `nas` (entry), `user` (User-Name), `station` (Calling-Station-Id), `result` (`accept`/`reject`) and for a
  reject its `reason` — the first cause the handler recorded (e.g. `user not in any store`, `outside Login-Time`,
  `usage limit reached`), else `credentials or method rejected`.
- **`auth.log.sql.url`** (+ `.user`, `.password`, `.table`, default `auth_log`): the same into PostgreSQL; the
  RADIUS server creates the table if missing (`id, authdate, nas, username, calling_station_id, reply, reason`).
- Both may be set. Workers only offer entries to a bounded queue (`auth.log.queue`, 10 000); a thread of its own
  writes batches. A full queue, a failing disk or database drops entries and counts them
  (`radiusward_server_auth_log_entries_total{result}`), never slows a decision.
- Accepts and rejects decided by this RADIUS server are logged; challenges (EAP rounds) and unanswered requests are not,
  and proxied requests are logged by their home server. Passwords are never written.

## Consequences
- Rotation is by day; retention is the operator's (a cron job or a partition drop).
- The log is per RADIUS server; entries of all RADIUS servers meet in the shared table.
- Not reloadable: it starts with the RADIUS server.

## Amended 2026-12-21

TACACS+ logins and command authorizations are in the log too (ADR 0070). Each entry now says its `protocol`
(`radius` or `tacacs`) and, for an authorization, its `command` (the command line, or `shell` for a shell's start), as
columns of the table (added to an older one, its rows `radius`) and as fields of a TACACS+ line in the files; RADIUS
lines are unchanged. An authorization is filed under the virtual server of its device, not `default`, so a list of
denied commands needs no parsing of the reason. Since 2026-12-26 the command keeps no secrets: the word after
`secret`, `password`, `key`, `community`, `auth`, `priv` and the like (past an encryption type or algorithm) is
`<hidden>`, as in traces (ADR 0052), so `username bob secret 5 <hidden>`; entries written before stay as they are.
TACACS+ accounting, the command audit trail the sinks keep (ADR 0070), still records what the device sends.

Each entry also says which RADIUS server answered (`server_id` in the table, its `server.id`), the method (`PAP`, `CHAP`,
`MS-CHAPv2`, `PEAP`, `EAP-TLS`, …) and the request's NAS-Port-Type, by fixed names so nothing is allocated per request;
the table gets an index on `authdate`, which every search by time uses. Since 2026-12-27 it also gets one by user, result
and time (`auth_log_user_login`), so the last logins of many users are found without reading the log, which is never
shortened: for 2,000 users in 5 million entries 40 ms instead of 1 s. It takes about half the table's size again. One
server builds it with `CREATE INDEX CONCURRENTLY` after its first entry, on a connection of its own, so logging goes on;
one left half built by a stop is built again. A wrong password, a request without a password
or user name, and a failed EAP method now say so, instead of `credentials or method rejected`, which stays for a reject
nothing named.

An EAP conversation whose device stops answering (it expires after `auth.eap.timeout`) is logged too, as a reject with
the outer identity, the device, the method and where it stopped: before a method was chosen, in the TLS handshake (most
often a device that does not trust the server's certificate, which otherwise left no trace), or inside the tunnel. A
worker handling any EAP round sweeps the expired ones, at most once a second, so they are logged while EAP requests
come in; one its device brings back too late, and one a full table makes room by, are logged too (up to 4,096 waiting
between sweeps). They also count as `abandoned` in `radiusward_server_eap_total`.

An entry also says what decided it: the identity store that found the user (`store`, for a tunneled method the store of
the inner identity), the user's groups (`groups`, comma-separated), and for an accept a short summary of what the device
was given (`reply_summary`, in JSON `replySummary`): the VLAN (Tunnel-Private-Group-Id), Session-Timeout, Filter-Id, the
speed and Framed-IP-Address, read from the Access-Accept as sent. It answers "why is this user on that VLAN?" without a
trace. The speed is read from the vendors' attributes that carry a rate: WISPr's Bandwidth-Max-Down and -Up and Huawei's
Output- and Input-Average-Rate (bit/s, written `Speed 10 Mbit/s down, 2 Mbit/s up`; one vendor's pair, WISPr's before
Huawei's, never one vendor's down beside another's up), and MikroTik's Rate-Limit in its own words beside it
(`Rate-Limit 2M/10M`); vendors that set a speed by a policy's name (a Filter-Id, a QoS profile) show that name. A
control character in a value is written `?`: a NUL would fail the log's batch in PostgreSQL.
Other reply attributes and secrets are left out; the summary is built only when the log writes, off the decision.
The table's existing `reply` column keeps holding `Access-Accept` or `Access-Reject`.

An accept also says whether the login gave a one-time code (`one_time_code`, in JSON `oneTimeCode`: true when a TOTP
code was accepted in that request, false when none was), so the admin logins without a second factor can be counted;
a reject leaves it empty.

An entry also says where the device connected, as the request named it: the switch port or line (`nas_port_id`, in JSON
`nasPortId`, from NAS-Port-Id) and the access point and network (`called_station_id`, in JSON `calledStation`, from
Called-Station-Id, which an access point usually sends as its MAC and the SSID, `A4-83-E7-00-11-22:staff`). For a
rejected login that is often the first question. A TACACS+ login has no `reply_summary`: it gets no RADIUS reply, and
what the device then allows comes from the TACACS+ rules ([ADR 0070](0070-tacacs-plus.md)).

## Amended 2026-12-30: why an EAP login was refused

Most refused EAP logins said `EAP method failed`, and only a trace knew more. The log and the `cause` of
`radiusward_server_access_rejects_total` now have the reason, one of a few fixed texts:

| Reason | When |
|---|---|
| `client certificate revoked`, `client certificate expired`, `client certificate not valid yet` | the certificate's own state |
| `client certificate's revocation status unknown` | no current CRL of its issuer, or the OCSP responder did not answer |
| `client certificate of an unknown CA` | it leads to no CA of `auth.eap.tls.ca` |
| `client certificate not accepted` | any other fault of the certificate |
| `no client certificate` | the device sent none; many send none when they have none of the CAs the server names |
| `identity is not a name of the client certificate` | `auth.eap.tls.identity` |
| `server certificate refused by the device` | the device's alert: it does not trust the server's CA or name |
| `TLS handshake failed` | anything else in the handshake |

A cause found inside a tunnel (`wrong password`, `user not in any store`, …) is kept until the conversation ends: PEAP
tells the device first and rejects a round or two later, and that reject lost it. A device that goes silent after such a
failure is logged with the cause, not as abandoned. `EAP method failed` stays for what is none of these. The trace keeps
the details, such as the TLS library's words.

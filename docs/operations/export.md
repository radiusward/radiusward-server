# Export

Committed accounting reaches databases through the exporter inside every cluster member
([ADR 0017](../adr/0017-exporter.md)); the tables are described in [ADR 0018](../adr/0018-storage-model.md).
The Accounting-Response never waits for a database ([accounting contract](../accounting-contract.md)).

## Configure a sink

```properties
export.sinks=pg
sink.pg.type=postgres
sink.pg.url=jdbc:postgresql://db:5432/radius
sink.pg.user=radiusward
sink.pg.password=${env:PG_PASSWORD}
sink.pg.mode=sessions              # or sessions+events
sink.pg.radacct.view=true          # FreeRADIUS-compatible view over accounting_session
```

Every member gets the same configuration; the cluster decides which member exports (lease). All keys:
[configuration.md](../configuration.md#export). Several sinks at once: `export.sinks=pg,archive`, each with its
own cursor, lease and lag.

| Built-in type | Writes |
|---|---|
| `postgres` | `accounting_session` (one row per session), `accounting_event` with `mode=sessions+events`, `tacacs_accounting` (TACACS+ records, every mode), `radacct` view; PostgreSQL 16+ |
| `radius` | Accounting-Requests to the home servers of proxied realms (`realms`, `virtual-servers`: whose events, `default` unless set, `*` for all, [ADR 0074](../adr/0074-virtual-servers.md); `servers`, `secret`, `transport` `udp`/`tls` with `tls.*`, `timeout`, `retries`, `strip`; `mode=sessions+events`), Acct-Delay-Time raised; a batch counts once every request is acknowledged ([ADR 0037](../adr/0037-proxying.md)) |
| `file` | JSON lines (`{"type":"event"…}`, `{"type":"session"…}`, `{"type":"tacacs"…}`) in `dir`, rotated at `max.file.size`; on the member holding the lease |

Other targets are plug-ins ([roadmap](../plans/roadmap.md#sinks), [writing a sink](../sinks/writing-a-sink.md)):
put the plug-in and its driver into `export.plugins.dir` (`/opt/radiusward/plugins` in the image).

## PostgreSQL

- **Schema:** created and migrated by the exporter (`schema.manage=auto`). Where the application may not run DDL:
  `radiusward admin export-schema > schema.sql` (`--type config` for the RADIUS servers' configuration database), apply it, set `schema.manage=validate` (checks the version and
  checksums) or `none`.
- **Sessions:** `accounting_session` holds open and closed sessions; `close_cause` 1 Stop, 2 NAS restart, 3 idle
  timeout (lost Stop; `stopped_at` is then the last event, or from state version 12 the last Interim even without progress),
  4 closed by an operator because its NAS no longer had it (`POST /coa/close`, state version 13,
  [ADR 0082](../adr/0082-closing-a-session-its-nas-no-longer-has.md); `stopped_at` its last event). Closed sessions are kept forever unless
  `sessions.retention` is set (e.g. `400d`). `nas_id` is the NAS entry, `nas_device` the device behind it when the
  entry sets `identity`, `virtual_server` the [virtual server](../configuration.md#virtual-servers-server) its requests
  arrived on (`default` for rows from before virtual servers); `acct_multi_session_id` links the sessions of one client across access points or links
  (roaming, multilink), indexed:
  `SELECT * FROM accounting_session WHERE acct_multi_session_id = $1 ORDER BY started_at`.
  Where the device connected, from schema version 10, on sessions (their latest known values) and events:
  `called_station_id` (an access point's MAC and the SSID, `A4-83-E7-00-11-22:staff`; before, it was kept nowhere),
  `nas_port_id` (the switch port or line), `nas_port_type` (19 Wireless-802.11, 15 Ethernet, 5 Virtual, …), and
  `framed_ipv6_prefix` and `delegated_ipv6_prefix` as `inet`, so `WHERE delegated_ipv6_prefix <<= '2001:db8::/32'`
  finds a pool's sessions. A prefix a device sends malformed is stored as NULL rather than failing the batch.
  Two partial indexes serve readers of the open sessions: newest first (`started_at DESC NULLS LAST, session_key`),
  and by SSID with the expression `substring(called_station_id from
  '^(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12}):(.+)$')`, which a query must repeat exactly to use it.
  Measured over 500,000 open and 2,000,000 closed sessions: the newest 50 in 0.1 ms instead of 150 ms, one SSID's
  in 0.1 ms instead of 340 ms.
- **Use per month** (schema version 12): `accounting_usage_month` holds each user's sessions, time online and data each
  way per month (UTC) of the sessions that started in it, one row per month, virtual server and user. A trigger on
  `accounting_session` keeps it: once per statement that writes a batch, with what the statement inserted or changed
  (the new values added, the old ones taken away), so it always equals the sessions summed. The purge of old
  sessions leaves it, so a past month's use stays after its sessions are gone. A reader that wants a month in another
  time zone takes the UTC month from it and the few hours at each end from `accounting_session` (`started_at` is
  indexed). Measured on 5 million sessions, 3 million of them this month from 100,000 users: a month's use per user,
  the top 100 by data, in 110–160 ms instead of 960–1,210 ms; a batch of 5,000 sessions written in about 395 ms
  instead of 285 ms (+40 %, still some 12,500 session updates a second). Upgrading to version 12 sums the sessions
  kept so far once (8 s for 5 million).
- **History** (`mode=sessions+events`): `accounting_event`, daily partitions by commit day, dropped after
  `events.retention` (default `90d`). It costs volume — at 500k sessions roughly 100 GB per day with 5-minute
  interims — so enable it only where you need every Interim.
- **Reading a large history** (schema version 11): indexes for readers that list the newest rows of a large table,
  so a page costs the rows it shows, not the whole range: events by `log_position` (newest first), ended sessions by
  `stopped_at DESC, session_key` (partial: only closed sessions), sessions by `started_at`, and sessions by the device's
  MAC as `lower(regexp_replace(calling_station_id, '[^0-9A-Fa-f]', '', 'g'))`, which a query must repeat exactly to
  use it. A user's or a device's events are found through their sessions, `session_key IN (SELECT session_key FROM
  accounting_session WHERE user_name = $1)`, since `session_key` is indexed on events: the events table keeps one
  more index only, the cheap one. Matching part of a name (`ILIKE '%…%'`) can use no index and reads every event of the
  time range.
  Measured on 10 million events over 30 days and 2 million sessions (one small PostgreSQL 17, 128 MB of shared
  buffers):

  | Reading | Without | With |
  |---|---|---|
  | the newest 50 events of 7 days | 196 ms | 9 ms |
  | one user's events of 7 days | 393 ms (`ILIKE`) | 1–5 ms (through their sessions) |
  | one MAC's events of 7 days | a scan of the range | 1–8 ms (through their sessions) |
  | the newest 100 sessions ended today, and their count | 61 ms | under 1 ms |
  | the sessions started in a month, summed per user | 254 ms | 100 ms |

  The times without the indexes grow with the table (ten times the events, about ten times as long); with them they
  stay where they are. What they cost the sink: an event insert about 11 % more (`log_position` only grows, so each
  insert lands at the index's end), an Interim's session update nothing measurable (no indexed column changes, so
  PostgreSQL updates the row in place), a Stop about 17 % more. An index on events by user name was left out: it made
  event inserts 70 % slower. Upgrading to version 11 builds the indexes on the existing rows, each partition locked
  against writes while its index is built (about 2 s per 10 million events); the exporter catches up afterwards.
- **Attributes:** typed columns for the common ones; the rest as JSON (`attributes=json`), raw bytes (`raw`) or
  not at all (`none`). Query JSON with `attributes->'Cisco.AVPair'->>0` (every attribute is an array).
- **Examples:** [deploy/compose/sql/examples.sql](../../deploy/compose/sql/examples.sql).

## Operating

```bash
radiusward admin sinks --members m0,m1,m2              # checkpoint, lag, owner, epoch, detached
curl -s http://member:9090/metrics | grep radiusward_export_
radiusward admin verify-export --jdbc-url … --ack-log acks.csv --nas-id 1001 --members m0,m1,m2
radiusward admin verify-export --config /etc/radiusward/cluster.properties --sink kafka \
    --ack-log acks.csv --nas-id 1001 --members m0,m1,m2       # a plug-in sink, read back through its plug-in
radiusward admin verify-export --jdbc-url … --tacacs-ack-log tacacs-acks.csv --nas-id 1001
    # TACACS+ records of radclient tacacs load (--nas-id: the devices' NAS entry): acknowledged ones exported once
```

| Situation | What happens | What to do |
|---|---|---|
| database down | ACKs continue, lag grows, the log is kept for the sink; the exporter tries again after 100 ms, doubling up to every 5 s | fix the database; within about 5 s the backlog drains on its own (alert `RadiuswardExportLagWarning` at 2 h) |
| required sink over `maxLag` | new accounting is not acknowledged (`EXPORT_LAG`), NAS devices retry and buffer | fix the sink; ACKs resume once it is below `maxLag` (alert `RadiuswardExportBlocking`) |
| optional sink over `maxLag` | detached: ACKs continue, the log is no longer held for it | after repair it re-attaches by itself if the log still holds its position; otherwise `admin resync` to the oldest position on disk (`radiusward_log_start_bytes`) and fill the gap from elsewhere |
| exporting member fails | another member takes the lease after the lease timeout (10 s) and continues from the checkpoint | nothing |
| bad rows | written row by row; rows that still fail go to `quarantine` | inspect `quarantine` |
| re-export a range | — | `admin resync --sink pg --position <p>`; sinks are idempotent, nothing is duplicated |

Lag policy per sink: `sink.<name>.required` (default `true`), `max.lag` (default `4h`), `max.lag.bytes`,
`on.max.lag` (`block` for required, `detach` otherwise). Keep `max.lag` below what the disk holds: at the
reference load 4 h is about 60 GB of log per member.

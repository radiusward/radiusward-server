# ADR 0075: NAS entries in the configuration database

Status: Accepted (2026-12-19). Builds on ADR 0074 (virtual servers; V6, the configuration database and its write API)
and ADR 0054 (configuration reload). ADR 0074 left NAS entries in the file: "NAS entries kept in a database, planned
separately, would join this database". This is that plan.

## Context

A virtual server made through the API (ADR 0074, V6c) can have one NAS entry of the database: its catch-all, over UDP,
with a secret the API generates. Every other NAS entry, on any transport — a switch with its own secret, a controller
on RadSec known by its certificate, a TACACS+ device with its key — is a `nas.<name>.*` block of the configuration
file. An operator who creates a virtual server in a console or with a script then edits a file on every RADIUS server
to give it its NAS clients, and restarts nothing but must reload each one.

`nas.dynamic.*` (ADR 0046) reads unknown addresses from a table, but only name, secret and vendor, cached per address:
not an entry with every option, and not on the stream transports.

## Decision

NAS entries live in the configuration database too, as a second kind of row next to virtual servers, read, checked and
applied the same way.

- **Rows.** `radiusward_config.nas_client`: a `name` (letters, digits, `-` and `_`, at most 63, starting with a letter
  or digit), its `settings` as `jsonb` — every key a file's `nas.<name>.*` takes, without the prefix (`address`,
  `vendor`, `virtual-server`, `message-authenticator`, `identity`, `radsec`, `radsec.identity`, `dtls`, `tcp`,
  `tacacs`, `coa.address`, `auth.stores`, `idle.timeout`, …) — a `version` from its own sequence, who changed it and
  when. Migration `V5__nas_client.sql`.
- **Secrets.** `nas_client_secret` (`name`, `key`, the sealed value): `secret`, `radsec.secret`, `dtls.secret`,
  `tacacs.key` and `coa.secret`, sealed with AES-256-GCM under `config.secrets.key-file` as a catch-all's secret is
  (V6b), each bound to its entry and key, so a sealed value moved to another row or key does not open. A setting named
  like a secret is refused in `settings`: secrets go only through the API's `secrets`, which are written, never read
  back. A row with a secret needs the key file; one without (a RadSec device known by its certificate alone) does not.
  The previous secret of a rotation (`secret.previous`) is not stored yet: rotation of a database entry is a later step.
- **One place per name.** A name the file has (`nas.<name>.*`), or that a virtual server's catch-all takes
  (`<virtual server>-catch-all`), is refused for a row; the file's entry is used. So file entries keep working
  unchanged, and moving one to the database means deleting it from the file at the same reload.
- **Applied as a reload.** The rows become `nas.<name>.<key> = value` with their secrets opened and join the file's
  settings and the virtual servers' rows; every RADIUS server polls (`config.sql.poll`) and applies a change as a
  reload does, the stream transports included (ADR 0074, S4a and S4b). A row that does not validate keeps that entry as
  it was (absent, if it never validated), reported in `/state` and the API, as a virtual server's row is. A row naming
  a virtual server that is not there is refused, and a virtual server of the database that NAS rows still name cannot be
  deleted (`409`), as for the file's entries.
- **The API** (`config.api.token`, the management port, JSON) — `GET /nas-clients[?virtual-server=<name>]`: every entry,
  the file's (`source: file`) and the database's (`source: database`, with `version`), with its virtual server and
  settings — secrets never, only the names of those set, and a file's `${env:...}` reference shown as written.
  `GET /nas-clients/{name}`. `POST /nas-clients` with `{"name", "settings", "secrets", "generate"}`: `secrets` sets
  values, `generate` names the ones the server makes, comma-separated (32 characters, answered this once). `PUT /nas-clients/{name}` with
  `If-Match` and `{"settings", "secrets", "generate"}`: settings replaced whole; a secret not named is kept, one set to
  `null` removed. `DELETE /nas-clients/{name}` with `If-Match`. Refusals as the virtual servers' API answers them:
  `422` with `[{"field", "message"}]` (the field a setting's key, or `secrets.<key>`), `409` for a name of the file or
  a catch-all, `412`/`428` for the version. A virtual server's own token reads its own entries only and writes nothing.
- **Logged**, not values: who created, changed or deleted which entry and which settings and secrets changed.

## Not in this step

- Devices behind an entry (`nas_device`: a MAC or NAS-Identifier with a name and labels) and an entry option that
  refuses unknown devices behind a catch-all — the console's AP list — come next, on these rows.
- Rotating a database entry's secret with an overlap, as the catch-all has (`secret/rotate`, `secret/end-overlap`).
- `nas.dynamic.*` stays as it is: unknown addresses looked up per packet, for large fleets that a table of entries does
  not fit.


## What each entry does (2026-12-20)

A console that lists NAS entries could not say which still send, which are rejected, or which unknown device is
knocking. Each server now counts per entry since it started (Access-Requests, accounting requests, accepted,
rejected, the last request and its IPv4 address) and keeps the recent unknown senders per virtual server with what
they looked like (the request's kind, its NAS-Identifier): in `activity` of `GET /nas-clients` and in `GET
/nas-clients/_unknown`. On the hot path nothing is allocated: an entry's counters are found by its name in a
concurrent map (created once, the first time it sends), and an unknown sender goes into a fixed table of 64 slots of
its receiving thread, one writer each, the oldest replaced; IPv6 senders are counted, not listed. The counters are
per server and since its start: a console adds them up across servers. TACACS+ is not counted here.

Kept in the database (2026-12-20): counts only in each server's memory started from zero on every restart, and a
console that reaches one server of several saw that one's traffic only (a device sending to the other looked never
heard from). Each server now writes its rows every `config.sql.activity` (30 s) on the configuration database's thread,
like its port state, to `nas_client_activity` (per server and entry) and `nas_unknown_sender` (per server and sender,
removed after a day), only the entries that changed, in tables with a fill factor of 70 so an update stays on its
page. At its first write a server reads back its own rows and goes on from them. The API adds this server's live
counts to the others' rows. Nothing changes on the packet path; a database that is down or slow only delays the
counts, which are totals and catch up at the next write.
## Consequences

- A console or script gives a virtual server its NAS clients, on every transport, without touching a file or reloading
  by hand; every RADIUS server takes them within `config.sql.poll`.
- The NAS table is rebuilt on every change of a row, as a reload rebuilds it: fine for hundreds or thousands of
  entries changed now and then, not for per-device churn (that is what `nas.dynamic.*` and the devices table are for).
- Secrets at rest are sealed; the key file stays on the RADIUS servers only. A console never sees a secret again after
  it set or received it.

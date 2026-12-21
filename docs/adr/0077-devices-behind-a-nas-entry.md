# ADR 0077: The devices behind a NAS entry

Status: Accepted (2026-12-20). Builds on ADR 0019 (devices behind NAT, told apart by an attribute), ADR 0074 (virtual
servers and their catch-all) and ADR 0075 (what each NAS entry does, kept in the configuration database).

## Context

A catch-all or a file entry with `identity = called-station-id` stands for many access points behind one address or
range: a hotel's 27 APs behind its NAT, a fleet of cloud-managed APs. radiusward tells them apart by the MAC in
Called-Station-Id for their sessions (ADR 0019), but kept no list of them. An operator could not see which APs send,
which went silent, which new one appeared, or — during a secret rotation — which APs still send the previous secret:
the rotation's counts are per secret, not per AP (ADR 0074, V2c).

## Decision

Each RADIUS server lists the devices it hears behind every NAS entry whose `identity` includes `called-station-id`,
by MAC, since it first heard each one.

- **What is counted per device:** the first and the last request, the IPv4 address the last came from, Access-Requests,
  accounting requests, accepted and rejected Access-Requests, and the secret its last request verified with: the
  current one or, during a rotation's overlap, the previous one.
- **Only verified requests count.** A device is listed after its request verified with the entry's secret, so a sender
  inside the entry's range without the secret cannot fill the list with made-up MACs. A request without a MAC in
  Called-Station-Id (often an Interim or Stop) is not counted per device; the entry's own counters (ADR 0075) still
  count it.
- **The MAC is a number.** Called-Station-Id normalised as for sessions (any notation, `:SSID` dropped) and read as the
  `long` of its 12 hex digits, without allocating. A value that is not a MAC is not listed.
- **A bounded table per entry, no allocation on the hot path.** Each entry gets a table at its first device: an
  open-addressing set of MACs in atomic arrays, sized for `server.nas.devices.max` devices (default 4096) at half load,
  written by the receiving threads and the access workers at once without locks. A full table counts further devices
  as `notListed` without listing them. 64 bytes per slot and two slots per device: 512 KB for an entry with the default, allocated
  only for entries that tell devices apart by MAC and only once one sends. `ServerAllocationIT` measures the accounting
  and the access paths with devices listed.
- **Kept like the entries' activity (ADR 0075).** Each server writes its changed rows every `config.sql.activity` to
  `nas_device_activity` (per server, entry and MAC; fill factor 70), reads its own back at its first write and goes on
  from them; a device not heard from for 30 days is removed. The API adds this server's live rows to the others'.
- **The API.** `GET /nas-clients/{name}/devices` lists the devices of every server, the latest first, with `q` to find
  one by part of its MAC in any notation; `409` for an entry that does not tell devices apart by MAC. While the entry's
  previous secret is accepted, a device heard from since the server loaded the rotation has `secret` (`current` or
  `previous`), and the answer has the rotation's `since` and `until`.

## Registered and blocked devices (D2, 2026-12-21)

Listing APs shows the one that appeared; an operator also needs to say which are theirs, and to shut one out.

- **Kept in the configuration database:** `nas_device` (entry, MAC, name, `registered` or `blocked`, who and when),
  written through `PUT` and `DELETE /nas-clients/{name}/devices/{mac}` and `POST /nas-clients/{name}/devices` (an
  import of several in one transaction) with `config.api.token`. Every server reads the table at each
  `config.sql.poll`; the one that wrote applies it at once. A database that cannot be read keeps the last ones.
- **Refusing:** a blocked MAC is answered nothing, as an unknown address is (RFC 2865); with
  `nas.<name>.devices.unknown = refuse` (a catch-all's `catch-all.unknown`) so is every MAC not registered — the
  lock-down after a site's APs are all known. Only an entry that tells devices apart by MAC takes the setting. A request
  without a MAC is not refused: Interim and Stop often leave Called-Station-Id out, and the entry's secret verified it.
  A refused request is still counted with its device (`refused`), so a new AP shows up to be registered, and as
  `device_refused` of the RADIUS server.
- **On the hot path:** each entry's registered and blocked MACs are sorted `long` arrays, replaced whole when the
  table changes; a request costs a map look-up by the entry's name and a binary search, without allocating. Whether an
  entry refuses unknown devices is part of the NAS registry, swapped with it by a reload.
- **Listing:** `GET .../devices` gives each device its `state` (`registered`, `blocked`, or `new` when neither) and
  `name`, lists registered devices never heard from, counts them by state and silence, and filters by `state` or by
  part of a MAC or name.

## Guests per device (D3, 2026-12-21)

"Which AP carries the lobby's guests" is a count of open sessions, and the sessions are the cluster's and the sink's,
not the RADIUS server's. The cluster can be asked for pages of 64 sessions only: counting one entry's devices would
read every open session, thousands of round trips at half a million sessions, for one page view. The PostgreSQL sink's
`accounting_session` already has each session's `nas_device` (ADR 0019) and `virtual_server`, so the count is one
grouped query over the open sessions of one virtual server.

- **Where from:** `server.sessions.sql.url` (`.user`, `.password`), the sink's database, as the IP pools and usage
  counters read `accounting_session` from theirs. Read for the API only, one connection per question, with a 5-second
  statement timeout; a read-only user is enough.
- **Index:** the sink's schema version 8 adds a partial index on `(virtual_server, nas_device)` of the open sessions
  with a device, so the count reads only those.
- **In the API:** each device has `guests`; a registered device this server has not heard from still has its guests
  when sessions of it are open. Without the setting, or when the database cannot be read, the devices are listed
  without `guests` and `guestsProblem` says why.
- Exported sessions lag the cluster by the exporter's batch; guests are as current as the sink, which a page view
  does not mind.

## Not in this step

- Devices told apart by NAS-Identifier or NAS-IP-Address: a string, not a number; listed later if asked for.
- One access point that sends a different BSSID per radio stays one device per BSSID (ADR 0019 defers it).

## Consequences

- A console shows the access points behind a catch-all, which went silent or appeared, and during a rotation which
  still send the previous secret — before ending the overlap cuts them off.
- The memory per entry that lists devices is fixed and known in advance; a flood of new MACs cannot grow it.
- Rows grow with the devices times the servers; at thousands of APs and a few servers, tens of thousands of small rows,
  written only when they change.

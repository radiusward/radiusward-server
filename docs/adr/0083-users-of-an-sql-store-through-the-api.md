# ADR 0083: Users of an SQL store changed through the API

Status: Accepted (2026-12-24).

## Context

Operators add, change and disable the people and devices of radiusward's SQL identity store by editing the
`radcheck` tables themselves ([ADR 0021](0021-identity-stores.md): the store is read-only, radiusward never creates
or changes the tables, never creates a hash). A console, or a script, needs to do it without database access of its
own: with the same password hashes the server verifies, the same check items it applies, and without two operators
overwriting each other. Only the RADIUS servers reach every store (an Active Directory store, later, too), so the API
belongs to them, like NAS clients ([ADR 0075](0075-nas-clients-in-the-database.md)).

## Decision

- **Opt-in per store**: `auth.store.<name>.writable = true` (type `sql`, on PostgreSQL, the driver the store ships
  with) lets the API change that store. Without
  it the store stays read-only as before; the API lists no such store.
- **The tables stay FreeRADIUS's**: a user is its rows in `radcheck` (credentials and check items), `radreply`
  (reply items) and `radusergroup` (groups, `priority` = their order, from 1). What these tables have no place for
  goes in one table of radiusward's own in the same database, `radiusward_user` (username, full name, when the
  password was set, created and changed, a version), created when the store starts if it is missing (the store's
  database user needs to be allowed to create it, or a DBA creates it from the documented statement). A user whose
  rows were written by hand, without such a row, is shown and changed all the same; its first save adds the row.
- **What the API writes**:
  - a password as `NT-Password` (works with PEAP/MS-CHAPv2, PAP and TACACS+) or `Crypt-Password` with bcrypt, cost
    12 (PAP, TTLS-PAP, TACACS+; not MS-CHAP) — radiusward now creates these two hashes, with the same code that
    verifies them; never `Cleartext-Password`. A password sent is kept by no one but the hash; one the server
    generates (16 characters) is answered once.
  - none for a user who logs in with a certificate (EAP-TLS) only.
  - the check items `Auth-Type := Reject` (disabled), `Expiration`, `Login-Time`, `Simultaneous-Use` and
    `Pool-Name`, and reply items the dictionary knows, with their operator (`=`, `:=`, `+=`).
  - other check items a user already has (written by hand) are kept as they are.
- **One change at a time**: every read answers the user's version; a change or delete names it (`If-Match`), and a
  stale one is refused (412), as for NAS clients. The rows of one user change in one transaction. Versions come from
  one sequence for users and groups (`radiusward_user_version`), as virtual servers' do, so a user deleted and added
  again never gets a version a client may still hold; deleting a group gives its members new versions, since a change
  read before would bring the group back. Of two adds of one name at once, the second is refused (409); a change of a
  user deleted while it waited finds none (404). A refusal leaves the database connection in the pool the server's
  logins use.
- **Endpoints** on the management port with `config.api.token` (a virtual server's own token reads and writes
  nothing here): `GET /users/stores` (the writable stores and the virtual servers that ask them),
  `GET /users/<store>?q=&group=&limit=&after=` (names, full names, groups, disabled, expiry; ordered by name; with
  `total=false` they are not counted, which on 100,000 users takes longer than reading a page),
  `GET /users/stores/<store>/groups` (their names), `GET`, `POST`, `PUT`, `DELETE /users/<store>/<name>`.
- **Groups** the same way, under `/users/groups/<store>`: their check items (allowed hours, devices at once, address
  pool, and conditions — comparisons with request attributes, so a group applies only to the requests that match,
  such as VPN logins) and reply items (a VLAN as the three tunnel attributes together, the session time, others the
  dictionary knows), their version in `radiusward_group` (groupname, created, changed, version). A change keeps the
  members; a delete removes the group from every user's groups. "Only on NAS clients with a label" and "one-time code
  required" per group are not offered: the server has neither as a group rule.
- **Devices** are users named by their MAC address with `Auth-Type := Accept` (MAC authentication: let in by the
  name alone), `Auth-Type := Reject` when blocked. The server finds a user by its exact User-Name, and NAS clients send
  a MAC in one notation of their own, so the API writes a device's MAC in the store's `mac.format` (default
  `aabbccddeeff`, what most send) whatever notation it is given, and finds one by any notation of its MAC. A list
  shows `people` or `devices` by whether the name is a MAC address; a disabled device stays a device (a MAC address
  as its name, `Auth-Type := Reject` and no password).
- **Directories** (the `ldap` store, Active Directory) are read, never written: `GET /users/directory/<store>` finds
  their people by part of the login name with the store's own `user.filter`, so it finds whom a login would, with full
  name, principal name, groups and whether the account may log in; computers' accounts are left out. **Block here**
  refuses a directory user in radiusward while the directory still lets them in (an incident, until the directory is
  changed): an entry of the same name with `Auth-Type := Reject` in a writable store asked before the directory —
  the first store that knows a user decides (ADR 0021). `GET /users/stores` names that store as the directory's
  `blockIn` only when it comes first on every virtual server that asks the directory; otherwise blocking there would
  not hold everywhere, and the console offers none.
- **Takes effect** within `auth.cache.ttl` on every server, as any change to the store's tables; nothing is sent to
  the cluster. Ending the sessions of a disabled user is the CoA API's (ADR 0036), which the caller asks for.

## Consequences

- ADR 0021's "radiusward only verifies, never creates hashes" now holds for stores that are not writable.
- A store's database user needs write rights on the five tables (and the right to create `radiusward_user` and
  `radiusward_group`, once).
- The console's Users pages are built on it; Active Directory users (read-only), devices and CSV imports follow as
  their own changes.

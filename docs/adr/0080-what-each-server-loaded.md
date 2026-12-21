# ADR 0080: What each server loaded

Status: Accepted (2026-12-21). Builds on ADR 0070 (TACACS+), ADR 0074 (the configuration database) and ADR 0076
(stored certificates, whose `GET /certificates/_loaded` this follows).

## Context

Every RADIUS server reads the TACACS+ rules file (`tacacs.rules`) on its own, and checks it for changes on its own.
A copy that did not reach one server, or a change with a typo that one server refused while another had not yet
looked, gives two servers different rules — and an admin who is let in by one and refused by the other. Nothing
showed it but each server's log. The same holds for the NAS entries: from the file on each server, and from the
configuration database. A console that shows the rules needs to say which rules run, where, and why a change did not
apply.

## Decision

- **Each server reports what it has loaded**, as JSON in the configuration database (`server_loaded_state`, config
  migration V15), written by its poller when it changes and at least every minute, like the TLS and proxy reports:
  - `tacacs`: the rules file's path, how many rules, the SHA-256 of its bytes, when they were loaded; and the last change
    that was refused (the rules in use kept) with its reason and line, until a change loads again. Reporting checks
    the file for a change first, as a request does, so a server without TACACS+ traffic reports the file as it is.
  - `nas`: how many NAS entries and a SHA-256 over their settings, and since when this server has had them. A
    secret's value is left out, not even hashed: a secret that differs between servers does not show here.
- **`GET /loaded`** on the management port, with `config.api.token`, puts them side by side — this server's now, the
  others' as they last wrote them, `stale` after three minutes — and says in `same` whether the checksums agree on
  every server that reports. A server that stopped reporting is shown, not compared. A virtual server's own token is
  refused: the rules file and the NAS entries are every virtual server's.

## Consequences

- The console can show "same on server-a and server-b", a red card with the refused change and its line, and when
  each server loaded what it runs; operators see a rollout that reached only some servers.
- A server writes one more small report per poll; a checksum over a hundred NAS entries costs nothing next to it.
- A differing NAS secret is not detected; the version of a database row and the file's own checksum remain the way to
  find one.

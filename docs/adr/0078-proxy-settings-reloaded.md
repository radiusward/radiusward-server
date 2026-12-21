# ADR 0078: Proxy settings reloaded

Status: Accepted (2026-12-21). Builds on ADR 0037 (proxying), ADR 0044 (the inner proxy), ADR 0054 (reloading),
ADR 0055 (proxy transports and rewriting), ADR 0059 (RFC 7585 discovery) and ADR 0074 (virtual servers, V2b).

## Context

Realms, pools and home servers (`proxy.*`, `realm.*`, `pool.*`, `home.*`, and a virtual server's own
`virtual-server.<name>.proxy.*` and the rest) were read at start only. A reload refused a change of a virtual server's
own and of a new virtual server with its own, and silently kept `default`'s old ones until a restart. So a partner's
new home server, a realm added for a roaming federation, or a pool moved to failover needed every RADIUS server
restarted; and a console that keeps a virtual server's realms in the configuration database could not change them at
all without one.

## Decision

A reload takes proxy settings like the others: built and checked before anything changes, put in use at once,
refused as a whole when one is wrong.

- **Replace and retire.** The proxies whose settings changed — `default`'s, or a virtual server's own — are built
  anew from the reloaded configuration, with their own socket and home server table, before the reload commits; a
  setting that does not build (an unknown pool, a rewrite the dictionary does not know, a home server name used twice)
  refuses the reload and nothing changes. At the commit the authentication agent sends new requests to the new
  proxies and goes on polling the replaced ones until their requests in flight are answered or have timed out
  (`proxy.timeout` × (`proxy.retries` + 1), plus a second), then closes them. A proxy whose settings did not change is
  kept as it is: its RadSec connections, its home servers' status and their counters stay.
- **What a replaced proxy loses** is what a restart loses for it: its connections (opened again on the first
  request), the home servers' alive or dead state (found again by the next Status-Server round), the realms found in
  DNS (looked up again), and its counters, which start again from zero, as after a restart.
- **The inner proxy** (ADR 0044) of `default`'s handler and of every virtual server's own follows the realms it
  sends to: a new one where they changed.
- **The CoA relay** takes the new realms and home servers at once; its listener (`proxy.coa.port`, and whether a
  home server relays CoA at all) is still read at start: changing that is refused as a restart-only change.
- **Turning proxying on or off** by a reload works like any other change: a proxy built, or retired. A new virtual
  server may come with proxy settings of its own.
- On the hot path nothing changes: the agent takes the new proxies from a handoff at the top of its loop, without
  allocating per packet.
- **A virtual server's home server secret is sealed.** `home.<id>.secret` of a virtual server in the configuration
  database was taken as a plain setting (only `auth.*` and `proxy.*` keys were secret settings), though a home server
  is `home.*`; now that its realms apply at once it is a secret setting like an identity store's password: sent in the
  write's `secrets`, sealed in `virtual_server_setting_secret` (config migration V13 widens its keys), refused in
  `settings`.

## Consequences

- Proxy settings, from the file or from a virtual server's rows in the configuration database, apply within seconds
  on every RADIUS server, without a restart; a console can edit realms and home servers.
- A changed proxy's RadSec connections are opened again; a change made often is more expensive than one kept, but
  changes are rare compared with requests.
- `home.<id>.*` metrics of a replaced proxy start again from zero, which metrics systems read as a counter reset.

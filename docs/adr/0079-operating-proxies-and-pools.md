# ADR 0079: Operating proxies and pools

Status: Accepted (2026-12-21). Builds on ADR 0037 (proxying), ADR 0050 and 0059 (IP pools) and ADR 0078 (proxy settings
reloaded).

## Context

With realms and pools changed without a restart (ADR 0078), the day-to-day work around them still needed a file
edit or a wait: a home server going into maintenance could only be taken out of its pools by changing them; a lease
held by a login whose session never started blocked its address until its lease ran out; a user name of a realm
nobody serves went to the identity stores, which asked Active Directory or the database for `bob@typo.com`. And a pool
whose range was made smaller went on handing out the addresses taken out of it: the table kept their rows.

## Decision

- **Drain and resume a home server** (`POST /proxy/homes/{name}/drain` and `/resume`, with `config.api.token`). A
  drained home server is chosen for no new request: failover takes the next one, load-balancing spreads its devices
  over the others; its status checks go on, so the proxy report shows when it answers. Kept in the configuration
  database (`home_server_drain`, config migration V14), read by every RADIUS server at start and at each poll, applied
  at once on the one that wrote, and to the proxies a reload builds. Every home server of a pool drained: its realm's
  requests are dropped and the NAS asks again. An EAP conversation under way on a drained home server moves with its
  next round, so it starts again; drain before the maintenance window, not during a peak.
- **Release a held lease** (`POST /pools/{name}/leases/{address}/release`). Only a lease that no open session uses —
  one held after an Access-Accept until its Accounting-Start is exported — is freed at once. One with an open session
  is refused: Disconnect ends the session, and its Stop frees the address; freeing it here would put two devices on
  one address.
- **Refuse unknown realms** (`proxy.unknown.realms = reject`, with `proxy.local.realms`). A User-Name of a realm no
  realm entry names and that is not one of the local realms is rejected at once, by the access worker, without asking
  any identity store; names without a realm and the local realms go to the stores as before. The reject is a reject
  like any other: delayed by `auth.reject.delay`, logged with the reason `realm not known here`. Refused next to a `*`
  realm, which takes every other realm. Only the outer User-Name is checked.
- **A smaller range** removes the pool's rows outside it when the pools are filled (at start and at each reload): an
  address taken out is never handed out again. One in use stays with its session — the NAS has it — and with its row
  gone, nobody gets it after. RADIUS servers running different ranges for the same pool during a rollout add and
  remove each other's rows until they agree.
- The proxy report already carried each home server's counters (requests, accepted, rejected, timeouts, …); it now
  also says whether one is drained.

## Consequences

- A home server's maintenance is a click before and after, on every RADIUS server, and survives their restarts.
- An operator can free an address a failed login holds without touching a session.
- Typos and foreign realms cost no store lookups, and no Active Directory lockout counts.
- Shrinking a pool is safe; growing it was already.

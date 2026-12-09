# ADR 0073: An HTTP identity store and credential verifier

Status: Accepted (2026-12-09), as proposed: the fixed contract, after TACACS+ on the roadmap. Extends ADR 0021 (identity stores), ADR 0025 (credential verifiers) and ADR 0018 (the
canonical attribute JSON). Plan: H1–H7 below and in the [roadmap](../plans/roadmap.md).

## Context
radiusward finds users in a users file, an SQL `radcheck` schema, or LDAP and Active Directory, and checks credentials
there or through a verifier (LDAP bind, Netlogon). Many deployments keep the answer elsewhere: a provisioning or
subscription service, a device registry, a captive portal, an IoT platform. The question they want answered is
rarely "what is alice's password": it is "may this device join this SSID on this access point, and in which VLAN",
which depends on the request, not only on the user name. Their teams write HTTP services, not Java plug-ins.

Today a store sees only the user name (`IdentityStore.lookup(String)`), and a Java plug-in is the only way to add a
source. Other RADIUS servers answer this with an HTTP module whose URLs and bodies are templates filled from the
request; flexible, but every deployment invents its own contract, and a wrong template fails at run time.

## Decision
- **An `http` identity store and an `http` credential verifier**, built in (`stores/http`), on the existing
  plug-in API: `auth.store.<name>.type = http`, `auth.verifier.<name>.type = http`. Credentials are still checked
  inside radiusward from what the store returns, so every method keeps working, EAP included; the verifier is for
  services that will not hand out a password or hash.
- **A store may see the request.** `IdentityStore` gets `lookup(String userName, AccessRequestView request)`, a
  default method that calls today's `lookup(String)`, so every store and plug-in keeps working. The view gives the
  NAS entry's name and the request's attributes as canonical JSON, made only when a store asks for it. A store that
  answers from the request declares so (`usesRequest()`), and the server then does not cache its answers by user
  name. For a tunnelled EAP method the user is the inner identity and the request is the outer Access-Request.
- **A fixed contract, not templates.** The store `POST`s JSON to `auth.store.<name>.url`:

  ```json
  { "user": "alice", "nas": "ap-floor-3",
    "request": { "NAS-Port-Type": ["Wireless-802.11"], "Calling-Station-Id": ["AA-BB-CC-DD-EE-FF"],
                 "Cisco-AVPair": ["audit-session-id=0A0000050001", "method=dot1x"],
                 "Vendor-99999-Attr-7": [{"base64": "AQID"}] } }
  ```

  and reads the answer:

  | Answer | Meaning |
  |---|---|
  | `200` with `{"check": [...], "reply": [...], "groups": [...]}` | the user, as a store returns one today: items in the users-file syntax (`"Tunnel-Private-Group-Id := 30"`), groups as `{"name", "check", "reply"}` |
  | `200` with `"Auth-Type := Reject"` among `check`, optional `"message"` | Access-Reject; the message is the cause in the authentication log ([ADR 0058](0058-authentication-log.md)) |
  | `404` | the store does not know the user: the next store is asked, as today |
  | any other status, a timeout, a refused connection, a body that is not the contract | the store is unavailable: the request is not answered and the NAS retries or fails over; never a guessed Accept or Reject |

  An answer with an attribute the server cannot encode, or a value that does not fit its attribute, is unavailable
  too (counted as `invalid`, logged once): an Accept without the VLAN it was meant to carry is worse than none.
  The verifier `POST`s `{"user", "password", "nas", "request"}` and reads `{"result": "accept" | "reject"}`; PAP and
  TTLS-PAP only, since MS-CHAP and PEAP need the NT hash, the same limit as an LDAP bind (ADR 0025).
- **Every attribute, both ways.**
  - The request carries all its attributes in the canonical JSON of ADR 0018: repeated attributes as arrays in
    order, vendor-specific attributes by their dictionary names (the bundled vendors and `dictionary.d`), attributes
    and vendors the dictionary does not know as `Attr-<type>` and `Vendor-<id>-Attr-<type>` with base64 values.
  - **Format version 2** decodes what version 1 leaves as base64: IPv6 addresses and prefixes, RFC 6929 extended
    attributes (types 241–246) by name, tagged attributes as `{"tag": n, "value": ...}`, TLVs as objects. The HTTP
    store uses version 2; sinks keep version 1, stored next to each row, until an operator switches them.
  - **Never sent**: `User-Password`, `CHAP-Password`, the MS-CHAP responses and `Tunnel-Password` (credentials are
    checked inside radiusward; the verifier gets the PAP password as its own field). Left out by default and
    available through `auth.store.<name>.request.include`: `EAP-Message`, `Message-Authenticator`, `State`.
  - Reply items may name any attribute: dictionary names, vendor-specific ones included, or the raw form
    `Vendor-<id>-Attr-<type> := 0x…` / `Attr-<type> := 0x…` for attributes no dictionary describes, the same names
    as in the request. `+=` adds another value. The NAS entry's vendor filter still applies (ADR 0022), raw items by
    their vendor id.
- **No new dependency.** The JDK's `HttpClient`, and a small strict JSON reader of our own (bounded size and depth;
  the code has a JSON writer and no reader). The store ships in the image like the LDAP store.
- **Bounded waiting.** Calls block an authentication worker, as SQL and LDAP look-ups do, within
  `auth.store.<name>.timeout` (`1500ms`). At most `max.in.flight` calls at once (default: the workers), so a slow
  service cannot hold every worker; after `breaker.failures` failures in a row (5) the store answers unavailable at
  once for `breaker.open` (5 s), then tries again with one request.
- **Secure by default.** HTTPS with `auth.store.<name>.ca`, an optional client certificate and key (mutual TLS), a
  bearer token from `token.file` or the environment, never from the settings file. Plain HTTP only with
  `insecure = true`, and the verifier refuses it: a PAP password never travels in clear. Passwords are masked in
  request traces ([ADR 0052](0052-request-traces.md)) and never logged.
- **Caching only when the service says so.** Answers are not cached by default; a `Cache-Control: max-age` from the
  service lets the server keep the answer for that user (and only for stores that do not use the request) within
  `auth.cache.ttl`. During one EAP conversation the store is asked once.
- **Metrics** per store: requests by result (`found`, `unknown`, `rejected`, `unavailable`, `invalid`,
  `breaker_open`) and latency, next to the existing store look-up metrics.

## Alternatives
- **Templated URLs and bodies**: any service can be reached without changing it, but each deployment invents its
  own contract, typos surface only at run time, and there is nothing to test against. A fixed contract can ship
  with a reference service and a contract test; a thin adapter in front of an existing service is usually a few
  lines.
- **A scripting language in the server** (Lua, JavaScript): runs arbitrary code on the authentication workers, a
  sandbox and a dependency to maintain; the HTTP service keeps that code in the operator's own stack.
- **gRPC**: a typed contract, but a large dependency and less familiar to the teams this is for.
- **A Java plug-in for each integration**: possible today (`IdentityStoreProvider`); it is what this replaces for
  teams that do not write Java.
- **Sending the password to the store**: one call instead of two parts, but every store answer would carry a
  credential decision, and MS-CHAP and EAP would not work; the verifier covers the PAP-only services.

## Consequences
- `auth-api` gains `AccessRequestView` and two default methods; existing plug-ins compile and run unchanged.
- The canonical JSON gets a version 2 shared by the HTTP store and, later, the sinks.
- Not in this ADR, each a later step: a webhook after the decision (Accept and Reject notifications), accounting to
  HTTP (a sink), and a call from the rule layer (ADR 0051), which would make every Accept depend on the network.

## Plan
| Step | Scope |
|---|---|
| H1 | `AccessRequestView` and `lookup(userName, request)` in `auth-api`, with the old method kept; the server passes the request and skips the user cache for stores that use it |
| H2 | Canonical JSON version 2 (IPv6, extended, tagged, TLV) beside version 1, with vendor fixtures; a strict JSON reader with fuzzing |
| H3 | Reply items in the raw form (`Vendor-<id>-Attr-<type>`, `Attr-<type>`) through the encoder and the vendor filter |
| H4 | The `http` store: contract, status mapping, limits, breaker, TLS and token, metrics, request traces |
| H5 | The `http` verifier (PAP and TTLS-PAP) |
| H6 | A reference service in `testing/test-peers`; integration tests (PAP, PEAP with `NT-Password`, MAC only, VSAs both ways, 404, 5xx, timeout, breaker); a benchmark step with a slow service |
| H7 | Documentation: `configuration.md`, a page on writing an HTTP authorization service, the website |

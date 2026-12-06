# Plan: TACACS+

Design: [ADR 0070](../adr/0070-tacacs-plus.md) (proposed). Protocol: [RFC 8907](https://www.rfc-editor.org/rfc/rfc8907),
over TLS 1.3: [RFC 9887](https://www.rfc-editor.org/rfc/rfc9887).

Status: designed (2026-12-06); waiting for decisions D1–D6 of the ADR. No code before them.

Each package is its own branch and pull request, merged when every test passes. The order assumes D1 (all three
services) and D3 (TLS from the start); other answers change T5 and T3.

| | What | Status |
|---|---|---|
| T1 | ADR 0070 and this plan | ✅ |
| T2 | the TACACS+ codec: header, obfuscation pad, the bodies of authentication, authorization and accounting; zero allocation, status codes for bad input, a fuzz test, `HotPathAllocationIT` | |
| T3 | the TACACS+ agent in the RADIUS server: TLS 1.3 (RFC 9887, port 300) and, per device and opt-in, plain TACACS+ (port 49); device entries in the NAS registry; single-connection mode; metrics | |
| T4 | authentication: PAP and the ASCII login (GETUSER, GETPASS), CHAP, MS-CHAPv1/v2, from the identity stores and verifiers; the reject delay; a TACACS+ client in `radiusward-client` and `radclient tacacs` | |
| T5 | authorization: the rule model (device groups, command sets, privilege levels, permit/deny; D2) and its evaluation; reload on `SIGHUP` | |
| T6 | accounting through the cluster: the log command, the state-machine rule behind a new state version, deduplication by device, `task_id` and record type, the REPLY after the commit | |
| T7 | export: the new record type in `export-api` (D5), the PostgreSQL, file and Kafka sinks; `verify-export` for TACACS+ records | |
| T8 | embedded radiusward and the JUnit extension: TACACS+ in tests, as for RADIUS | |
| T9 | interop against an independent TACACS+ client in a test image; a fault-injection scenario (leader killed under TACACS+ accounting load); dashboards and alerts | |
| T10 | the Helm chart, Compose and systemd; configuration and operations docs; the website's TACACS+ pages | |

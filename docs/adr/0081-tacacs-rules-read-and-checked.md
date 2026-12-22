# ADR 0081: TACACS+ rules read and checked through the API

Status: Accepted (2026-12-21). Builds on ADR 0070 (TACACS+) and ADR 0080 (what each server loaded).

## Context

The TACACS+ rules live in a file on each RADIUS server (`tacacs.rules`). Asking which rule decides a request needed
the admin tool on a machine with a copy of the file, and the user's groups typed by hand, while the server looks
them up in the identity stores. A console that shows the rules and answers "may dave run `configure terminal` on
access-sw-3?" needs both from the server, as the server runs them. Editing the rules from the console is a separate
decision (rules in the database, or the file written through an API) and is left for later: the file stays their
source.

## Decision

- **`GET /tacacs/rules`** on the management port returns the rules a server runs, as written: device groups (with the
  TACACS+ NAS entries each takes in), command sets (their permit and deny patterns in order, each with the comment written on its line as `note`) and rules in order (users,
  devices, permit or deny, command set, privilege and limits), each with its line in the file; the file's path,
  SHA-256 and load time, and a refused change. It also lists every TACACS+ NAS entry and whether anybody may log in to
  it, with its virtual server: one only a deny rule (or no rule) matches is in no group by mistake.
- **`GET /tacacs/rules/file`** returns the file's text as it runs, to download: a change that was refused is not in
  it, and its SHA-256 comes in a header. The file names privileged users and core devices; the console offers it to
  admins only and records each download in its audit log.
- **`POST /tacacs/check`** with a user, a NAS entry and a command line (empty: starting a shell) answers which rule
  decides, as the server would: permitted or not, the line, the command set and the pattern that decided, and the
  privilege and time limit of a shell. The user's groups are looked up in the identity stores the device's requests
  use, as the workers do, unless the request gives them (`"groups": "Helpdesk, NetOps"`). An unknown NAS entry or a
  missing user is a `422`; stores that do not answer, a `503`.
- Both need `config.api.token` itself: a virtual server's token is refused, the rules being every virtual server's.
  Neither changes anything.
- The rules keep what they were written as (users, devices and the command set by name, patterns as text, lines) next
  to what they compiled to, so showing them needs no second parser.

## Consequences

- The console's TACACS+ page can show the rules and a "Check who may do what" that uses the real groups.
- Checking a request asks the identity stores once, like an authorization: a directory that is slow makes the check
  slow, not the RADIUS server.
- The rules are read where they run: a server with another file answers with its own; `GET /loaded` says whether the
  servers agree (ADR 0080).

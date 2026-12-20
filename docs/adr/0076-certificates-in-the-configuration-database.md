# ADR 0076: Certificates in the configuration database

Status: Accepted (2026-12-20). Builds on ADR 0074 (virtual servers, the configuration database and its write API) and
ADR 0075 (NAS entries in that database, secrets sealed apart).

## Context

Every TLS certificate a RADIUS server shows — EAP's (`auth.eap.tls.certificate`), RadSec's and DTLS's
(`radsec.certificate`), TACACS+ over TLS's (`tacacs.tls.certificate`), a virtual server's own (ADR 0074) — and every CA
it trusts from devices is a file on each RADIUS server, named by the configuration. A virtual server made through the
API therefore still needs files copied to every server before it can offer RadSec or EAP, and renewing a certificate
means replacing files everywhere (a Kubernetes Secret, a configuration management run). An operator who manages
virtual servers and NAS entries from a console or a script has no way to give them their certificates.

## Decision

**Stored certificates.** The configuration database keeps named certificates (`certificate`): a *server* certificate
is its chain (PEM, the certificate first, then its intermediates) and its private key; a *CA* is one or more CA
certificates devices' certificates must chain to. The key is sealed like the secrets of ADR 0075: AES-256-GCM under
`config.secrets.key-file`, bound to the certificate's name, so the database alone never reveals it and a sealed key
copied to another row does not open. The API never returns a key; the certificates themselves are public and are
returned as PEM. Storing a server certificate needs `config.secrets.key-file`; a CA does not.

**Checked before it is stored.** A write is refused when the chain or the key does not parse, the key is not the
certificate's, the chain is out of order (each certificate must be signed by the next), the certificate has expired or
is not valid yet, its extended key use leaves out server authentication, or (for a CA) a certificate is not a CA. A
write that stores is answered with what was read — subject, names (SAN), issuer, the chain and where it ends, key type
and size, serial, SHA-256 fingerprint, validity — and with warnings that do not refuse it: no DNS name in the SAN (many
devices check only the SAN), a chain of the certificate alone whose issuer may be an intermediate, a validity longer
than Apple devices accept (398 days), a weak key (RSA under 2048 bits), expiry within 30 days. `POST
/certificates/_check` answers the same without storing, for a form that shows it before saving.

**Named by settings.** A TLS setting names a stored certificate as `db:<name>`: `radsec.certificate = db:lounge`
(its key comes with it: no `radsec.key`), `radsec.ca = db:airport-devices`, likewise below `tacacs.tls.` and
`auth.eap.tls.`, in a virtual server's own settings or the file's. A name that is not stored, or of the other kind,
refuses the settings that name it like any bad value. Renewing replaces a certificate under the same name, so no
virtual server changes; a certificate that a setting names cannot be deleted.

**Loaded as files.** Each RADIUS server writes every stored certificate as files in a directory of its own
(`config.sql.certificates.dir`, readable by the server's user only), atomically, before it applies the settings that
name them, and resolves `db:<name>` to those files. Every one, not only those named: a write that names one is checked
by loading it, at once. Everything that loads TLS material — EAP, RadSec, DTLS,
TACACS+ over TLS, revocation, the check for changed files every `reload` and the fall-back to the previous certificate
when a new one does not load — then works as it does for files the operator places. The directory is rebuilt from the
database at start. A key is on the server's disk, unencrypted, as with certificates kept in files; the database and
its backups hold it only sealed.

**Written through `/certificates`** on the management port with `config.api.token` (ADR 0074): list, one by name (with
`ETag`), its PEM, check, create, replace with `If-Match`, delete with `If-Match`; each certificate with the settings
that name it (`usedBy`). A virtual server's own token reads the certificates its virtual server names and writes
nothing.

## Steps

- **C1** — storage, checks and the API (this ADR's `certificate` table; nothing names a stored certificate yet).
- **C2** — `db:<name>` in TLS settings: resolved, written as files, reloaded on renewal; deletion refused while named.
- **C3** — what each RADIUS server loaded, files and stored certificates alike: fingerprint, validity, the last reload
  error, trusted CAs and their revocation (the console's certificate page). Each server writes a report per TLS
  context to `server_tls_state` from the configuration database's thread, like its port state, when one changes and
  at least every minute; `GET /certificates/_loaded` adds this server's live reports to the others'. A report is
  replaced only by a load that succeeded, so it always says what is served, with the last error beside it.

## Consequences

- Certificates follow virtual servers and NAS entries into the database: a console can create a virtual server with
  RadSec or EAP and renew its certificate, on every RADIUS server, without touching files.
- Certificates kept in files are unchanged; the two kinds mix freely (a virtual server may name a stored certificate
  and a CA file).
- Loading through files keeps one code path for TLS material, at the price of the key on each server's disk, as
  before. Loading keys from memory only is possible later without changing the API or the settings.
- Revocation stays in the settings (`revocation`, `crl`, `ocsp.url`, `revocation.soft.fail`) of the virtual server that
  names the CA.

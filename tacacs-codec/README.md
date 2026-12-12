# radiusward-tacacs-codec

`radiusward-tacacs-codec` reads and writes TACACS+ packets ([RFC 8907](https://www.rfc-editor.org/rfc/rfc8907))
without allocating per packet: the 12-byte header, the bodies of authentication, authorization and accounting with
their arguments, and the obfuscation of plain TACACS+. It is the codec of radiusward's TACACS+ server, released in
0.5.0 ([ADR 0070](../docs/adr/0070-tacacs-plus.md), [plan](../docs/plans/tacacs-plus.md)).

**Stability:** Internal: published for the radiusward server, its tools and `radiusward-client`; it may change in any
release.

## Use it

You normally do not depend on it directly: `radiusward-client` brings it for `TacacsClient`, and `radiusward-embedded`
and the radiusward server bring it for the TACACS+ server.

## What's inside

| Type | Role |
|---|---|
| `TacacsPacket` | reusable view over a received packet's header; `wrapRequest()` / `wrapReply()` check the version (major 0xC, minor 0 or 1), type, sequence number (odd from the client, even from the server), the body against a configured maximum and what arrived, and return a `TacacsStatus` instead of throwing; `packetLength()` says how much a stream must wait for |
| `Obfuscation` | the MD5 pad of §4.5 applied in place: the same call hides and reveals; skipped for a packet flagged unencrypted (TLS, [RFC 9887](https://www.rfc-editor.org/rfc/rfc9887)); one per thread |
| `AuthenStart`, `AuthenContinue`, `AuthenReply` | authentication (§5): START with action, privilege level, type, service, user, port, remote address and data; the server's REPLY; the client's CONTINUE; `expectedMinorVersion()` per §5.4.2 |
| `ServiceRequest` | the sealed base of `AuthorRequest` and `AcctRequest`: the fields they share (§6.1, §7.1), the authentication method, privilege level, type, service, user, port, remote address and `Arguments` |
| `AuthorRequest`, `AuthorResponse` | authorization (§6), with `Arguments` |
| `AcctRequest`, `AcctReply` | accounting (§7): START, STOP and WATCHDOG flags, with `Arguments` |
| `Arguments` | `name=value` (mandatory) and `name*value` (optional) as offsets into the buffer; `find(name)` without allocating |
| `TacacsEncoder` | writes every packet type, the server's replies and a client's requests, from reused `byte[]` fields; refuses a field too long for its length field |
| `Tacacs`, `TacacsStatus` | the numbers of RFC 8907; the outcome of decoding |

Bodies are read in place once revealed: wrap the header, apply the pad (plain TACACS+ only), then wrap the body that
the header's type and the session's state call for. Each body's fields must add up to exactly its length.

**Guarantees, enforced by tests:** every packet type laid out as RFC 8907 draws it; the pad matches a vector computed
independently and a plain reading of §4.5 at every block boundary; the decoder never throws or reads outside what
arrived (jqwik fuzzing of random bytes and of plausible headers with random bodies); no allocation per packet
(`TacacsAllocationIT`, a million rounds of all three services, obfuscated). Line coverage ≥ 90 %.
Throughput: `TacacsCodecBenchmark` in `testing/benchmarks`.

## Requirements

Java 25. Runtime dependency: Agrona (Apache-2.0).

## Learn more

- [TACACS+](../docs/tacacs.md): the server built on it
- [ADR 0070: TACACS+](../docs/adr/0070-tacacs-plus.md), [plan](../docs/plans/tacacs-plus.md)
- [radiusward-client](../client/README.md): `TacacsClient`, a device's side built on it

## License

Apache-2.0.

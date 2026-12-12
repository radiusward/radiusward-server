# test-peers

A throwaway certificate authority and fake RADIUS peers that answer accounting over UDP, TCP, TLS and DTLS, for every
module's tests; test infrastructure, never shipped. Depends on `radius-codec` (to check and answer the packets) and
Bouncy Castle (`bcprov`, `bcpkix`) for the certificates.

| Class | What it does |
|---|---|
| `TestPki` | a CA with a server certificate as PEM files in a directory: client certificates (EC P-256 by default, or RSA 2048, with subject alternative names such as a UPN), an intermediate CA, certificates that have expired or are not valid yet (`issue`), certificate chains and keys as PEM (`writeChain`, `writeKey`), a CRL (`crl`), an OCSP responder on localhost (`ocspResponder`), and TLS or DTLS client contexts (`clientContext`, `chainContext`) |
| `UdpResponder` | a RADIUS accounting server over UDP on 127.0.0.1: keeps every authentic Accounting-Request and answers it, unless told to stay `silent` like a home server that is down |
| `StreamResponder` | the same over plain TCP, or TLS with client certificates required (RadSec); can drop a connection after some packets, or refuse connections beyond `maxOpen` |
| `DtlsResponder` | the same over DTLS 1.2 (RFC 7360), client certificates required; can leave every n-th request unanswered, as a lost datagram |

```java
var pki = new TestPki(dir, "radiusward");          // pki.caPem, pki.serverPem, pki.serverKey
try (var home = new UdpResponder(secret)) {
    // send accounting to home.address(), then look at home.packets
}
```

Tests: `TestPkiTest`.

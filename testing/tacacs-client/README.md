# TACACS+ interop clients

Two independent TACACS+ clients for radiusward's tests, never for production ([ADR 0070](../../docs/adr/0070-tacacs-plus.md)):

| Command | Client | Transports | Requests |
|---|---|---|---|
| `tacplus` | Ansible's [`tacacs_plus`](https://github.com/ansible/tacacs_plus) 2.6 (Python, BSD) | plain TACACS+ | `pap`, `chap`, `ascii`, `author`, `acct start\|stop\|watchdog` |
| `tacacs-tls` | a small program (`tls/main.go`) on [`gotacacs`](https://github.com/vitalvas/gotacacs) 0.5 (Go, MIT) | TACACS+ over TLS 1.3 (RFC 9887), plain | `pap`, `ascii`, `author`, `acct start\|stop\|watchdog` |

Both print the answer's status (`PASS`, `FAIL`, `PASS_ADD`, `SUCCESS`, `ERROR`, …), then its arguments, one per
line:

```bash
tacplus --host host.docker.internal --port 49 --key k author alice service=shell cmd=show
tacacs-tls --server host.docker.internal:300 --ca ca.pem --cert device.pem --key device.key \
    --server-name radiusward.embedded acct start alice task_id=1 service=shell
```

`gotacacs` 0.5 sends PAP with header minor version 0, where RFC 8907 §5.4.2 requires 1 for PAP, CHAP and MS-CHAP:
radiusward answers that with ERROR, and the test logs in with ASCII instead (and checks the ERROR). Python's
`tacacs_plus` sends PAP and CHAP with minor version 1.

Used by `TacacsInteropIT` in `testing/test-harness` (Testcontainers): an embedded radiusward listening on every
address, the container reaching it at `host.docker.internal`, the device's certificate from the embedded server's
throwaway CA copied into `/work`.

Published as `ghcr.io/radiusward/radiusward-test-images:tacacs-client-<hash>`; tests pull it and build from this
directory only when that tag is missing ([test images](../../docs/testing/strategy.md#test-images)). After a change to
`tls/main.go`'s imports, `go mod tidy` in `tls/` (in a `golang` container) updates `go.sum`.

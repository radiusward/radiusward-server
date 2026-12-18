# radiusward-radclient

A command-line RADIUS client for testing radiusward or any RADIUS server: it sends accounting and Access-Requests and
verifies the answers, replays and decodes recorded packets, and generates load from many simulated NAS with an
acknowledgement log that `radiusward admin` checks against the cluster. As a TACACS+ device it sends logins,
authorization and accounting requests, and TACACS+ accounting under load. `radiusward-radclient` is shipped in
`radiusward.jar` (the distribution) and the container image as `radclient`.

**Stability:** Internal: published as a dependency of the distribution (`radiusward.jar`); it may change in any release.

## Use it

You normally do not depend on it directly: run it from `radiusward.jar` or the image. To send RADIUS requests from
Java code or tests, use [`radiusward-client`](../../client/README.md) instead.

```bash
java -jar radiusward.jar radclient --help                         # the distribution
docker run --rm radiusward:dev radclient --help                    # the image
./mvnw -pl tools/radclient -am package -DskipTests                 # or a standalone jar from the sources
java -jar tools/radclient/target/radclient.jar --help
```

## What's inside

| Command | What it does |
|---|---|
| `acct` | builds and sends an Accounting-Request (Start, Interim, Stop, Accounting-On/Off), with vendor profiles, waits for and verifies the response |
| `auth` | sends an Access-Request with PAP, CHAP or MS-CHAPv2 and Message-Authenticator, verifies the Access-Accept or Access-Reject |
| `replay` | re-signs and sends a recorded packet (a fixture or a hex file) |
| `decode` | pretty-prints a packet with dictionary names, or turns a capture into a vendor fixture (`--fixture`) |
| `load` | sessions over simulated NAS, Start/Interim/Stop, paced, retransmitting, with an ack log; optionally Access-Requests beside them |
| `tacacs` | one TACACS+ login (PAP, CHAP, MS-CHAP, MS-CHAPv2, ASCII, `enable`), authorization or accounting request, over TLS or plain TACACS+, and its answer; `tacacs load`: accounting tasks under load with an ack log |

The classes behind them:

| Class | Role |
|---|---|
| `RadClient`, `Options` | the command line; a minimal `--key value` / `--flag` parser |
| `PacketBuilder`, `PacketPrinter`, `UdpExchange`, `StreamExchange`, `FixtureWriter` | `acct`, `auth`, `replay` and `decode`; one request over UDP, or over a fresh TCP or RadSec connection |
| `LoadCommand` | `load`: accounting, Access-Requests or EAP logins at a rate, over UDP or long-lived links |
| `LoadGenerator`, `AccessLoad`, `EapLoad` over `RequestPorts` | the sessions; the Access-Requests beside them; whole EAP logins with the TLS-based methods |
| `Transport`, `StreamLink` | how load travels: UDP, or long-lived links (TCP, RadSec, DTLS); one such link to one server, as a NAS keeps it |
| `TacacsCommand`, `TacacsLoad` | `tacacs login\|author\|acct` over TLS or plain TACACS+; `tacacs load`, accounting tasks with an ack log |

## Example

```bash
# build and send an Accounting-Request, wait for and verify the response
radclient acct --server 127.0.0.1:1813 --secret testing123 \
               --status start|interim|stop|on|off --session-id abc123 \
               [--vendor aruba|cisco|huawei|juniper|juniper-erx|meraki|mikrotik|mikrotik-hotspot|open-mesh|ruckus|ubiquiti] [--user alice] [--nas-ip 192.0.2.1] \
               [--attr Name=Value]... [--message-authenticator] [--id N] [--retries 3] [--timeout 3s]

# send an Access-Request (with Message-Authenticator) and verify the Access-Accept or Access-Reject
radclient auth --server 127.0.0.1:1812 --secret testing123 --user alice --password secret \
               [--method pap|chap|mschapv2] [--nas-ip 192.0.2.1] [--calling-station-id 02-00-00-00-00-01] \
               [--attr Name=Value]... [--id N] [--retries 3] [--timeout 3s]

# the same over RadSec (RFC 6614): TLS with the NAS's certificate, port 2083 by default, the secret "radsec" unless
# --secret says otherwise; or plain TCP (RFC 6613) with --transport tcp. acct and replay take --transport too.
# One connection per request, nothing sent twice (a stream is reliable); exit 1 when no answer comes within --timeout.
radclient auth --server radius.example.org --transport radsec \
               --tls-cert nas.pem --tls-key nas.key --tls-ca ca.pem --user alice --password secret

# a TACACS+ login, authorization or accounting request; exit 0 on PASS (or PASS_ADD, PASS_REPL, SUCCESS)
radclient tacacs login --server 127.0.0.1:49 --key tac_plus_key --user alice --password secret \
               [--method pap|chap|mschap|mschapv2|ascii [--code 123456]] [--enable 15]
radclient tacacs author --server 127.0.0.1:300 --tls-ca ca.pem --tls-cert device.pem --tls-key device.key \
               --user alice --arg service=shell --arg cmd=show --arg cmd-arg=running-config
radclient tacacs acct --server 127.0.0.1:49 --key tac_plus_key --user alice --acct start --arg task_id=1
# every tacacs request also takes [--port tty0] [--remote-address addr] (the device's line and the user's address
# the request names) and [--timeout 5s]; --acct start|stop|watchdog (default start); --server's port defaults to 49
# with --key, 300 with --tls-ca

# TACACS+ accounting under load: tasks of START, WATCHDOGs and STOP, each with its own task_id, over
# --connections connections; a record answered ERROR or not at all is sent again unchanged, as a device does.
# Every attempt goes to the ack log (task_id,index,record,acked,attempt,latency_ms) for admin verify-export
radclient tacacs load --server 127.0.0.1:49 --key tac_plus_key [--tasks 100] [--watchdogs 1] [--connections 4] \
               [--rate 0] [--retries 3] [--timeout 5s] [--user load] [--task-prefix load-<ms>] [--ack-log tacacs-acks.csv] \
               [--start-time <s>]   # with the same --task-prefix: the same records again, all duplicates

# re-sign and send a recorded packet (fixture or hex file)
radclient replay radius-codec/src/test/resources/fixtures/huawei/interim.fixture --server 127.0.0.1:1813 --secret s

# pretty-print a packet, or turn a capture into a vendor fixture (docs/testing/vendor-captures.md)
radclient decode 0401001a00000000000000000000000000000000280600000002
radclient decode <hex|file> --fixture [--anonymise] [--comment "device model, firmware: interim"]

# load: sessions over simulated NAS, Start/Interim/Stop, paced, retransmitting, with an ack log
radclient load --server 127.0.0.1:1813,127.0.0.1:1814 --secret testing123 --nas 10 --sessions 1000 \
               --rate 1000 --duration 60s --interim 10s [--timeout 3s] [--retries 3] [--retry-other-server] \
               [--no-stop] [--ack-log acks.csv] [--first-session 0] [--shared-session-ids] \
               [--access-rate 100 [--auth-server 127.0.0.1:1812,...] [--auth-users alice,bob] [--auth-password p] \
                [--auth-methods pap,chap,mschapv2] [--reject-ratio 0.05]]

# load over long-lived links: RadSec (port 2083 by default), plain TCP or DTLS, with a reconnect storm after 30 s
radclient load --server 127.0.0.1:2083 --secret radsec --transport radsec --connections 4 \
               --tls-cert nas.pem --tls-key nas.key --tls-ca ca.pem --rate 1000 --duration 60s [--reconnect-at 30s]
```

Durations (`--timeout`, `--duration`, `--interim`) are written as in the settings: `250ms`, `3s`, `5m`, `1h`; a
number without a unit is seconds. Lists (`--server`, `--auth-users`, ...) are comma-separated.

**auth.** It builds PAP (RFC 2865), CHAP (RFC 1994: CHAP-Challenge and CHAP-Password) or MS-CHAPv2 (RFC 2759:
MS-CHAP-Challenge and MS-CHAP2-Response) credentials; `--server` defaults to port 1812. It always sends
Message-Authenticator, which RADIUS servers require by default.

**load.** It prints sent/acked/failed/retransmissions and p50/p99/max latency; the ack log has one line per event
(`session_id,status,session_time,acked,attempts,latency_ms,nas_identifier`). Each simulated NAS sends its own
NAS-Identifier (`nas<n>`) from this one address, like access points behind NAT; `--shared-session-ids` makes them
reuse the same Acct-Session-Ids, which only a NAS entry with `identity = nas-identifier` keeps apart
([ADR 0019](../../docs/adr/0019-nas-device-identity.md)). It retransmits the identical datagram like a NAS, so it
exercises the RADIUS servers' response caches and the cluster's dedup. With `--retry-other-server` a retransmission
goes to the next server; over RadSec, TCP or DTLS, where a request is never sent again on the same connection
(RFC 6613 §2.6.1), a request whose connection breaks or that gets no answer on it goes to an open connection of
another server, with a new identifier and signed again, as a NAS fails over. `radiusward admin verify-acks` checks an ack
log against the replicated state. `--sessions` is the total; the request rate is at most sessions / interim. Several
generators in parallel need distinct `--first-session` values.

With `--access-rate`, `load` also sends that many Access-Requests per second for the same duration, round-robin over
`--auth-users` (default `load`), all with `--auth-password` (default `load`), and over `--auth-methods`; a
`--reject-ratio` share (default 5 %) carries a wrong password, so rejects appear too. They go to `--auth-server`, by
default the accounting servers' hosts on port 1812. `--sessions 0` sends Access-Requests only.

`--vendor cisco-bng,mikrotik,...` adds a vendor preset's attributes to every accounting request of a NAS (NAS *i* gets
the *i*-th preset, round-robin), encoded once: the presets of `acct --vendor`, and `cisco-bng`, a dozen synthetic Cisco
AVPairs sized like a broadband gateway's accounting (about 450 bytes), to load the sinks' JSON of attributes without a
column of their own. The summary line
`access:` counts accepts, rejects, challenges, timeouts and unexpected answers (a wrong password accepted or a right
one rejected); either of the last two makes the exit code non-zero.

With TLS-based EAP methods in `--auth-methods` (`eap-tls`, `peap`, `ttls`, `teap`; not mixed with the others) the
`--access-rate` counts whole EAP logins instead, over UDP: each runs Access-Requests and Access-Challenges until the
Accept or Reject, with the published supplicant (`radiusward-client`), PEAP with MS-CHAPv2 inside, TTLS with PAP,
TEAP with Basic-Password-Auth. `--eap-threads` (default 32) run them side by side, each with its own socket. They trust
`--tls-ca`; EAP-TLS presents `--tls-cert` and `--tls-key` with the identity `--eap-tls-identity` (default the first
user). `--eap-resume` makes each of the `--eap-threads` a device that roams back: its later logins resume its own session
(EAP-TLS, PEAP, TTLS and TEAP; PEAP and TTLS then also skip their inner method, TEAP runs it again). The summary line `eap:` counts started,
accepted, rejected and failed logins, the logins per second, how many resumed a session (a session older than the
login, as the RADIUS server tells; the round count shows it only for PEAP and TTLS, which also skip their inner method),
the average rounds and the latency of a whole login, and names the first failure; a failed or rejected login makes the exit code non-zero.

```bash
radclient load --server 127.0.0.1:1813 --secret testing123 --sessions 0 --access-rate 100 --duration 60s \
    --auth-methods peap,eap-tls --tls-ca certs/ca.pem --tls-cert certs/client.pem --tls-key certs/client.key
```

`--transport radsec` (RFC 6614) or `--transport tcp` (RFC 6613) sends both over long-lived streams instead of UDP:
`--connections` per server in all (default 2), each with its own 256 identifiers. Over RadSec authentication and
accounting go to the same port (2083, the shared secret `radsec` by RFC 6614), over TCP to ports 1812 and 1813; when
both go to the same servers they split the connections, at least one each, and with `--sessions 0` the
Access-Requests have them all. RadSec takes the client's certificate and key and the servers' CA as PEM files
(`--tls-cert`, `--tls-key`, `--tls-ca`). A request is not sent again on its connection (RFC 6613 §2.6.1): a timeout
counts it as failed. `--transport dtls` (RFC 7360) keeps `--connections` DTLS 1.2 associations per server instead, each
from a UDP port of its own, with the same certificate options and port 2083 (the shared secret inside DTLS is the
server's `nas.<name>.dtls.secret`, `radius/dtls` by default): one RADIUS packet per record and datagram; being
datagrams, an unanswered request is sent again on its association after `--timeout`, up to `--retries` times, and a
handshake that takes longer than `--timeout` (a flight lost on the way) begins again. Over every link transport the run
begins once the links are open (waiting at most `--timeout`), so its first requests do not go out as one burst. A connection the server drops is opened again after a pause, as a NAS would: 100 ms, doubled up
to 5 s while the server keeps dropping it (a server at its connection limit closes new ones at once), back to 100 ms
after an answer; its requests in flight go out again then, or count as failed once all their attempts' time has
passed, so a run ends on time. New requests go to open connections first. `--reconnect-at` closes and
reopens every connection at once at that time, as after a RADIUS server restart, and prints how long until every
connection was open again: the reconnect storm.

**Attributes and options.**

- `--attr` takes dictionary names, including vendor paths (`<Vendor>.<Attribute>=...`); integers accept `VALUE`
  names (`NAS-Port-Type=Virtual`), any type accepts `0x` hex.
- `Event-Timestamp` defaults to now; `--attr Event-Timestamp=<unix seconds>` replaces it, e.g. to send a delayed
  Start after its Interim:

  ```bash
  now=$(date +%s)
  radclient acct --server 127.0.0.1:1813 --secret testing123 --status interim --session-id s9 \
      --attr Acct-Session-Time=300 --attr Event-Timestamp=$now        # session created without a Start
  radclient acct --server 127.0.0.1:1813 --secret testing123 --status start --session-id s9 \
      --attr Event-Timestamp=$((now - 300))                         # late Start: acknowledged, merged
  ```
- Retransmissions resend the identical datagram, like a NAS, which is what radiusward's deduplication has to handle.
- `--dictionary-dir` adds operator dictionaries.
- Exit codes: `0` verified Accounting-Response or Access-Accept, `1` no response, `2` invalid or unauthentic
  response, `3` Access-Reject or Access-Challenge, `64` usage error. For `tacacs`: `0` PASS, PASS_ADD, PASS_REPL or
  SUCCESS, `3` any other answer.

The optional interop test (`./mvnw -Pinterop verify`) replays every vendor fixture against a locally installed
`radiusd`; it is skipped when `radiusd` is not installed.

## Requirements

- Java 25.
- `--add-exports java.base/jdk.internal.misc=ALL-UNNAMED` for Agrona; `radiusward.jar` and `radclient.jar` set it in
  their manifests.
- Depends on `radiusward-client`, `radiusward-codec` (Agrona, Apache-2.0), the bundled dictionaries,
  `radiusward-auth-api` and `radiusward-units`.

## Learn more

- [Testing strategy](../../docs/testing/strategy.md), [vendor captures](../../docs/testing/vendor-captures.md),
  [benchmarks](../../docs/testing/benchmarks.md)
- [Local cluster](../../docs/operations/local-cluster.md)
- [ADR 0019: NAS device identity](../../docs/adr/0019-nas-device-identity.md)
- [TACACS+](../../docs/tacacs.md), [ADR 0070: TACACS+](../../docs/adr/0070-tacacs-plus.md)
- [`radiusward-admin-cli`](../admin-cli/README.md), [`radiusward-client`](../../client/README.md),
  [`distribution`](../../distribution/README.md)

## License

Apache-2.0.

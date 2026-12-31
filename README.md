# radiusward

[![CI](https://github.com/radiusward/radiusward-server/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/radiusward/radiusward-server/actions/workflows/ci.yml)
[![CodeQL](https://github.com/radiusward/radiusward-server/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/radiusward/radiusward-server/security/code-scanning)
[![Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=radiusward_radiusward-server&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=radiusward_radiusward-server)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=radiusward_radiusward-server&metric=coverage)](https://sonarcloud.io/component_measures?id=radiusward_radiusward-server&metric=coverage)
[![Maintainability](https://sonarcloud.io/api/project_badges/measure?project=radiusward_radiusward-server&metric=sqale_rating)](https://sonarcloud.io/project/overview?id=radiusward_radiusward-server)
[![Integration tests](https://img.shields.io/endpoint?url=https://radiusward.github.io/radiusward-server/badges/integration.json)](https://radiusward.github.io/radiusward-server/integration/)
[![End-to-end tests](https://img.shields.io/endpoint?url=https://radiusward.github.io/radiusward-server/badges/e2e.json)](https://radiusward.github.io/radiusward-server/e2e/)
[![Fault injection](https://img.shields.io/endpoint?url=https://radiusward.github.io/radiusward-server/badges/linux.json)](https://radiusward.github.io/radiusward-server/linux/)
[![Kubernetes](https://img.shields.io/endpoint?url=https://radiusward.github.io/radiusward-server/badges/k8s.json)](https://radiusward.github.io/radiusward-server/k8s/)
[![Benchmark](https://img.shields.io/endpoint?url=https://radiusward.github.io/radiusward-server/badges/bench.json)](https://radiusward.github.io/radiusward-server/benchmarks/)
[![Release](https://img.shields.io/github/v/release/radiusward/radiusward-server)](https://github.com/radiusward/radiusward-server/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A replicated RADIUS server for Java — accounting and authentication — with a TACACS+ server for device
administration, built on [Aeron Cluster](https://github.com/aeron-io/aeron).

radiusward answers an Accounting-Request only after the record is **durably committed on a majority
of a three-node cluster** (fsync on), so an acknowledged accounting record survives the loss of any
single node. Duplicate and retransmitted requests — including retries that arrive through another
RADIUS server after a failover — are recognised and answered without being counted twice.

Access-Requests are decided by the RADIUS servers from identity stores (users file, SQL, LDAP/Active Directory,
Netlogon); what must be shared between RADIUS servers — simultaneous-use counts, SIM sequence numbers — lives in the
same replicated state.

The same servers answer **TACACS+** (RFC 8907, and over TLS 1.3 by RFC 9887) for switches, routers and firewalls:
administrators' logins are decided by those identity stores, the commands they may run by a rules file, and each
accounting record is committed by the cluster before the device hears SUCCESS, like RADIUS accounting.

The latest release is [0.6.1](https://github.com/radiusward/radiusward-server/releases/tag/v0.6.1), a fix of 0.6.0,
which brought virtual servers and the management API: the container image, a Helm chart, the Kafka sink plug-in and the
libraries for developers. Documentation for operators and developers: [radiusward.com](https://radiusward.com/docs/); where the
project is going: the [roadmap](docs/plans/roadmap.md).

## What it does

- **Accounting**: acknowledged only after the commit; deduplication of retransmissions across RADIUS servers;
  Accounting-On/Off; idle sessions closed; export to PostgreSQL, JSON-lines files, Kafka (a plug-in, one Kafka
  transaction per batch), or forwarded to other RADIUS servers ([docs/accounting-contract.md](docs/accounting-contract.md)).
- **Authentication methods**: PAP, CHAP, MS-CHAPv1/v2, EAP-MD5, EAP-TLS, PEAP (MS-CHAPv2, GTC, TLS inside, crypto
  binding), TTLS (PAP, CHAP, MS-CHAP, EAP inside), TEAP, EAP-pwd, EAP-SIM, EAP-AKA, EAP-AKA′ (pseudonyms and fast
  re-authentication); TOTP as a second factor; stored passwords from cleartext to bcrypt, SHA-crypt, yescrypt and
  NT hashes.
- **Identity stores**: users file, SQL (`radcheck` layout), LDAP/Active Directory, Active Directory over Netlogon
  (pure Java); plug-in API for more.
- **Transports**: UDP over IPv4 and IPv6, RadSec (RADIUS over TLS), RADIUS over DTLS and over TCP; NAS entries by
  address, network or client certificate, or looked up in SQL on demand.
- **Virtual servers**: several RADIUS and TACACS+ services on one cluster, split by listening port, each with its own
  NAS entries, secrets, identity stores, EAP and certificates, connection pools and API token; defined in the file or
  in a configuration database written through an API, and changed by a reload without a restart
  ([ADR 0074](docs/adr/0074-virtual-servers.md)).
- **Policy**: check and reply items, groups, Simultaneous-Use across all RADIUS servers, login times, expiry, usage
  counters, IPv4 and IPv6 address pools, Chargeable-User-Identity, a small rule layer.
- **Proxying**: realms to pools of home servers over UDP, TLS, TCP or DTLS with failover and load balancing, RFC 7585
  discovery, per-realm rewriting, inner-tunnel proxying, CoA relay.
- **CoA and Disconnect**: by user or session through an HTTP API, disconnect-oldest for Simultaneous-Use.
- **TACACS+** for device administration, over TLS 1.3 (RFC 9887, port 300) or plain (RFC 8907, port 49): logins
  (PAP, CHAP, MS-CHAP, interactive ASCII, `enable` levels) with the same identity stores, command authorization by a
  rules file reloaded on change and checked with `radiusward admin tacacs-check`, accounting committed by the cluster
  and exported to every sink like RADIUS accounting; single-connection mode, a Grafana dashboard and alert rules
  ([docs/tacacs.md](docs/tacacs.md)).
- **Operations**: Prometheus metrics with six Grafana dashboards and alert rules
  ([monitoring](docs/operations/monitoring.md)), per-request traces, an authentication log, delayed rejects,
  configuration reload on SIGHUP; public multi-arch container images, a Helm chart and systemd units.
- **Recovery**: a member that lost its disk reseeds itself from the others
  ([ADR 0063](docs/adr/0063-seeding-a-replaced-member.md)); `cluster-backup` keeps a continuous backup outside the
  cluster, and `cluster-restore` or `cluster.restore.from` brings back a cluster that lost its quorum
  ([backup](docs/operations/backup.md)).

## Architecture in short

[![radiusward architecture: NAS and network devices → RADIUS servers A and B (RADIUS and TACACS+) → a three-member Aeron Cluster → exporter and sinks](docs/architecture.png)](docs/architecture.png)

<sub>Click the diagram to open it full size.</sub>

- **RADIUS servers** (stateless, NIO): own the sockets, validate and authenticate packets, extract the hot attributes
  without allocating, forward accounting to the cluster and reply after commit; decide Access-Requests on worker
  threads from the identity stores. TACACS+ runs in the same process on a thread of its own: its logins go to the
  same workers, its accounting to the same cluster.
- **Cluster** (Aeron Cluster, 3 nodes): replicated, fsynced log; per-session deduplication; snapshots; the shared
  state of authentication (reservations, sequence numbers); TACACS+ accounting records, deduplicated by their content.
- **Exporter** (inside every member): tails the committed log into pluggable sinks — PostgreSQL, JSON files and RADIUS
  forwarding built in, Kafka as a plug-in ([docs/sinks/kafka.md](docs/sinks/kafka.md)), more on the
  [roadmap](docs/plans/roadmap.md#sinks). `radiusward admin verify-export` checks any of them that can be read back
  against the acknowledged sessions.

Test reports of the integration, end-to-end, fault-injection and Kubernetes suites, and the benchmarks:
[radiusward.github.io/radiusward-server](https://radiusward.github.io/radiusward-server/).

## Benchmarks

`scripts/bench.py` raises the request rate step by step, up to 64,000/s, until p99 latency passes 500 ms or a request
goes unanswered, for accounting, authentication and a mix, kills the leader under load and runs the JMH suite
([docs/testing/benchmarks.md](docs/testing/benchmarks.md), [ADR 0066](docs/adr/0066-benchmarks.md)). It runs weekly
on a GitHub runner and the results are [published](https://radiusward.github.io/radiusward-server/benchmarks/). On a
shared 4-vCPU runner, where three members, two RADIUS servers and the load generators share the CPUs — a lower bound — the
run of 2026-11-29 passed every step up to 32,000/s: **at least 31,778 accounting requests/s** (each replicated to three
members with fsync), **31,133 Access-Requests/s** and **31,276/s mixed**; a leader killed at 22,244 accounting
requests/s left every request answered, the longest wait 3.5 s. GitHub's runners differ in speed from run to run, so
results vary between weeks; the published pages show each run's machine. The hot path alone handles about 1.3 million
packets/s on one core (JMH). The ceilings per profile on AWS,
with the generators on their own machines, are measured with `scripts/bench-aws.sh`.

Details: [docs/architecture.md](docs/architecture.md) · what an ACK guarantees:
[docs/accounting-contract.md](docs/accounting-contract.md) · decisions: [docs/adr](docs/adr) · every setting:
[docs/configuration.md](docs/configuration.md).

## Quickstart with Docker

```bash
export RADIUSWARD_IMAGE=ghcr.io/radiusward/radiusward-server:0.6.1   # or build: ./mvnw -q install -DskipTests &&
                                                                     #   docker build -f deploy/docker/Dockerfile -t radiusward:dev .
docker compose -f deploy/compose/compose.yaml up -d --wait   # 3 members + 2 servers, fsync on
docker compose -f deploy/compose/compose.yaml run --rm tools acct --server server-a:1813 \
     --secret testing123 --status start --session-id abc123
deploy/compose/demo-failover.sh                              # kill -9 the leader under load, nothing lost
```

Released images (public, amd64 and arm64): `ghcr.io/radiusward/radiusward-server:0.6.1` (also `latest`; `edge` follows
`main`)
([docs/operations/docker.md](docs/operations/docker.md)); a `backup` profile in compose runs the continuous backup, and
`compose.kafka.yaml` adds a Kafka and the Kafka sink plug-in, `compose.radsec.yaml` RadSec on both RADIUS servers,
`compose.tacacs.yaml` plain TACACS+ with demo users and a rules file:

```bash
docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.tacacs.yaml up -d --wait
docker compose -f deploy/compose/compose.yaml -f deploy/compose/compose.tacacs.yaml run --rm tools \
     tacacs login --server server-a:4949 --key tac_plus_key --user alice --password secret   # PASS (Hello, alice)
```

Authorization, accounting, the rules file and TLS: [docs/tacacs.md](docs/tacacs.md) and the walkthrough on
[radiusward.com](https://radiusward.com/docs/device-administration/tacacs/).

## Kubernetes

```bash
helm install radiusward oci://ghcr.io/radiusward/charts/radiusward --version 0.6.1 \
     -n radius --create-namespace -f my-values.yaml          # or the chart in deploy/helm/radiusward
```

Three members and two RADIUS servers, each RADIUS server with its own address for the NAS's primary and secondary server —
[docs/operations/kubernetes.md](docs/operations/kubernetes.md).
The chart also runs the continuous backup, installs the Kafka sink plug-in on request (`node.export.kafka`), opens
TACACS+ on request (`server.tacacs`: ports 300 and 49 on each RADIUS server's Service, the rules in a ConfigMap reloaded
without a restart) and ships the dashboards and alert rules; it is tested nightly on kind
under load (leader killed, members and RADIUS servers rolled, a volume replaced, a lost quorum restored).
On Amazon ECS: [docs/operations/aws-ecs.md](docs/operations/aws-ecs.md) with example CloudFormation and Terraform
templates for Graviton in [deploy/aws](deploy/aws). On plain hosts with systemd:
[docs/operations/bare-metal.md](docs/operations/bare-metal.md). Restoring after a lost quorum:
[docs/operations/backup.md](docs/operations/backup.md).

## Quickstart without Docker

Requirements: JDK 25+.

```bash
./mvnw -Pquick -T1C verify             # build + unit tests (~1 min; ./mvnw verify adds the integration tests, ~10 min)
scripts/run-local.sh start             # 3 cluster members + 2 servers as separate JVMs
scripts/run-local.sh wait-ready && scripts/run-local.sh status

java -jar tools/radclient/target/radclient.jar acct --server 127.0.0.1:1813 --secret testing123 \
     --status start --session-id abc123 --user alice --vendor cisco

scripts/run-local.sh demo-failover     # load through both servers, kill -9 the leader, nothing lost
./mvnw -Pe2e verify                    # end-to-end tests against real processes
scripts/linux-tests.sh                 # fault injection in containers (needs Docker; nightly in CI)
```

More in [docs/operations/local-cluster.md](docs/operations/local-cluster.md) and
[docs/configuration.md](docs/configuration.md).

### Authentication in a few lines

```properties
server.auth.enabled = true
auth.stores = local
auth.store.local.type = file
auth.store.local.path = /etc/radiusward/users       # alice  Cleartext-Password := "secret"
auth.store.local.mschap = true                      # MS-CHAPv2 (PEAP) from Cleartext-Password
auth.eap.methods = peap, ttls, tls
auth.eap.tls.certificate = /etc/radiusward/server.pem
auth.eap.tls.key = /etc/radiusward/server.key
auth.eap.tls.ca = /etc/radiusward/ca.pem
```

Stores, methods, RadSec, proxying and policies: [docs/configuration.md](docs/configuration.md#identity-stores).

## Use it as a library (development and tests)

Applications and devices that speak RADIUS can test against radiusward inside their own JVM: one cluster member and
one RADIUS server (or three members) with authentication, EAP and accounting, gone when the test ends. It is for
development and tests, not for production.

```xml
<dependencyManagement>
    <dependencies>
        <dependency>
            <groupId>io.radiusward</groupId>
            <artifactId>radiusward-bom</artifactId>
            <version>0.6.1</version>
            <type>pom</type>
            <scope>import</scope>
        </dependency>
    </dependencies>
</dependencyManagement>
<dependencies>
    <dependency>
        <groupId>io.radiusward</groupId>
        <artifactId>radiusward-junit</artifactId>  <!-- or radiusward-embedded without JUnit -->
        <scope>test</scope>
    </dependency>
</dependencies>
```

```java
@Radiusward(users = "alice:secret", eap = "peap")
class NasTest {
    @Test
    void login(RadiusClient nas, EmbeddedRadiusward radius) {
        assertThat(nas.pap("alice", "secret").orElseThrow().isAccept()).isTrue();
        assertThat(nas.eap(EapLogin.peap("alice", "secret").trust(radius.ca())).accepted()).isTrue();
    }
}
```

- Java 25 and the JVM option `--add-exports java.base/jdk.internal.misc=ALL-UNNAMED` (Surefire's `argLine`).
- The packages are on GitHub Packages, which needs a GitHub token with `read:packages` even for public packages:
  add the repository `https://maven.pkg.github.com/radiusward/radiusward-server` with id `github` and the token in
  `~/.m2/settings.xml` ([release.md](docs/operations/release.md#maven-artifacts)). Maven Central follows. The pages
  for developers:
  [radiusward.com/docs/develop](https://radiusward.com/docs/develop/overview/).
- TACACS+ too: `@Radiusward(tacacsRules = {"alice priv-lvl=15 commands=all"})` adds a `TacacsClient` parameter that
  logs in, asks for authorization and sends accounting, and `radius.awaitTacacsAccounting(n)` returns the committed
  records ([example](testing/embedded-consumer)).
- The developer's own identity store, credential verifier and accounting sink plug in through the same interfaces
  as in production: [embedded](embedded/README.md), [JUnit](junit/README.md), the [client](client/README.md) with its
  EAP supplicant (PEAP, TTLS, TEAP, TLS, pwd, SIM, AKA), and a complete project:
  [testing/embedded-consumer](testing/embedded-consumer).

## Modules

| Module | What it is |
|---|---|
| [`units`](units/README.md) | durations, sizes, lists, hex and PEM files in settings, read alike everywhere |
| [`protocol`](protocol/README.md) | SBE messages between RADIUS servers, cluster and tools |
| [`common`](common/README.md) | configuration, profiles, management HTTP server, non-blocking logging |
| [`cluster-service`](cluster-service/README.md) | deterministic accounting state machine (dedup, sessions, snapshots) |
| [`cluster-node`](cluster-node/README.md) | launches a cluster member; seeding, continuous backup and restore |
| [`server`](server/README.md) | RADIUS server: accounting, authentication, EAP, RadSec/DTLS/TCP, proxying, CoA; the TACACS+ server; virtual servers by port |
| [`export-api`](export-api/README.md) | sink plug-in API, canonical attribute encoding, migration runner (public) |
| [`exporter`](exporter/README.md) | exports the committed log to sinks (lease, state-machine reducer) |
| [`sinks/postgres`](sinks/postgres/README.md) | PostgreSQL sink |
| [`sinks/file`](sinks/file/README.md) | JSON-lines sink |
| [`sinks/kafka`](sinks/kafka/README.md) | Kafka sink, one transaction per batch; a plug-in outside the image (zip on every release) |
| [`sinks/radius`](sinks/radius/README.md) | forwards accounting of proxied realms to their home servers |
| [`auth-api`](auth-api/README.md) | identity store and credential verifier plug-in API (public) |
| [`stores/file`](stores/file/README.md) | users-file identity store |
| [`stores/sql`](stores/sql/README.md) | SQL identity store (`radcheck` schema) |
| [`stores/ldap`](stores/ldap/README.md) | LDAP/Active Directory identity store and bind verifier |
| [`verifiers/netlogon`](verifiers/netlogon/README.md) | Active Directory over Netlogon, pure Java (MS-CHAPv1/v2, PAP) |
| [`eap`](eap/README.md) | EAP primitives shared by the server and the client's supplicant |
| [`client`](client/README.md) | RADIUS client for tests: PAP, CHAP, MS-CHAPv2, an EAP supplicant for every method, accounting, CoA; a TACACS+ client (public) |
| [`embedded`](embedded/README.md) | radiusward inside a JVM for development and tests (public) |
| [`junit`](junit/README.md) | JUnit extension: an embedded radiusward per test class or test (public) |
| [`bom`](bom/README.md) | the versions of every published artifact, imported once (public) |
| [`distribution`](distribution/README.md) | the runnable `radiusward.jar` |
| [`radius-dictionary`](radius-dictionary/README.md) | FreeRADIUS-format dictionary parser and attribute tree |
| [`radius-dictionary-freeradius`](radius-dictionary-freeradius/README.md) | Bundled FreeRADIUS dictionaries (CC BY 4.0) |
| [`radius-codegen`](radius-codegen/README.md) | Generates constants and the hot-attribute extractor |
| [`radius-codec`](radius-codec/README.md) | Zero-allocation RADIUS packet codec |
| [`tacacs-codec`](tacacs-codec/README.md) | Zero-allocation TACACS+ packet codec (RFC 8907), for the TACACS+ server ([docs/tacacs.md](docs/tacacs.md)) |
| [`tools/radclient`](tools/radclient/README.md) | Command-line test client: accounting and Access-Requests (PAP, CHAP, MS-CHAPv2), replays, decoding, load; TACACS+ login, authorization, accounting and load |
| [`tools/admin-cli`](tools/admin-cli/README.md) | replicated state, sinks, export checks against PostgreSQL or a sink's plug-in (Kafka) for RADIUS and TACACS+, resync, CoA/Disconnect, state versions, a dry run of the TACACS+ rules |
| [`testing/test-harness`](testing/test-harness/README.md) | in-JVM local cluster, dev mode |
| [`testing/test-support`](testing/test-support) | `Await`, `Ports` and report steps for every module's tests |
| [`testing/test-peers`](testing/test-peers) | a throwaway PKI and fake RADIUS peers over UDP, TCP, TLS and DTLS for every module's tests |
| [`testing/embedded-consumer`](testing/embedded-consumer) | a developer's project outside the build that uses the published libraries |
| [`testing/e2e-tests`](testing/e2e-tests/README.md) | end-to-end tests against real processes (`-Pe2e`) |
| [`testing/linux-tests`](testing/linux-tests/README.md) | fault injection in containers: power loss, partitions, full disk, overload (`-Plinux`) |
| [`testing/benchmarks`](testing/benchmarks/README.md) | JMH benchmarks |
| [`testing/coverage`](testing/coverage/README.md) | Aggregate coverage over unit + integration tests, module floors (`-Pcoverage`) |
| [`testing/test-images`](testing/test-images/README.md) | the prebuilt public test images (`ghcr.io/radiusward/radiusward-test-images`), built locally when not published |
| [`testing/interop-debs`](testing/interop-debs/README.md) | the interop tests' server packages as `.deb` files for CI |
| [`testing/eapol-test`](testing/eapol-test/README.md) | wpa_supplicant's `eapol_test` with its SIM/USIM simulator, for the EAP interop tests |
| [`testing/radsec-client`](testing/radsec-client/README.md) | radsecproxy and clients for the RadSec and DTLS interop tests |
| [`testing/tacacs-client`](testing/tacacs-client/README.md) | two independent TACACS+ clients, in Python and Go, for the TACACS+ interop tests |
| [`testing/samba-ad`](testing/samba-ad/README.md) | Samba AD domain controller for the LDAP and Netlogon tests |

## Supported vendors

All 190+ vendors in the bundled FreeRADIUS dictionaries are decoded. Cisco, Juniper (Junos 2636 and
ERX/Unisphere 4874 for MX subscriber management), MikroTik, Huawei, Meraki and Ruckus additionally
have generated accessors, deduplication profiles (Phase 1)
and test fixtures; Aruba, Ubiquiti UniFi, Open-Mesh and MikroTik hotspots have test fixtures too. Operators can add or override dictionaries in `/etc/radiusward/dictionary.d/`
([docs/dictionaries.md](docs/dictionaries.md)).

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).

### Third-party resources

The RADIUS dictionary files in `radius-dictionary-freeradius` come from the
[FreeRADIUS](https://freeradius.org/) project and are licensed under the
[Creative Commons Attribution 4.0 International License (CC BY 4.0)](radius-dictionary-freeradius/LICENSE-CC-BY-4.0.txt).
Copyright The FreeRADIUS Server project and contributors. Source commit and the one change made are
recorded in [NOTICE](NOTICE) and [THIRD-PARTY-LICENSES.md](THIRD-PARTY-LICENSES.md).

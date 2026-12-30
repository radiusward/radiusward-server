# Contributing to radiusward

Thanks for helping. This guide is the single source of truth for how the project is built and which
rules every change follows. Background and decisions: [docs/architecture.md](docs/architecture.md),
[docs/accounting-contract.md](docs/accounting-contract.md), [docs/adr](docs/adr).

Current state: Phases 0–3, **Phase 4** (Helm chart, systemd, seeding and backup, nightly Kubernetes tests) and
**Phase 5** (authentication, EAP, RadSec, DTLS, CoA/Disconnect, proxying), **TACACS+** ([docs/tacacs.md](docs/tacacs.md)) and
virtual servers split by port ([ADR 0074](docs/adr/0074-virtual-servers.md)) are done. The HTTP identity store
([ADR 0073](docs/adr/0073-http-identity-store.md)) is next, then Phase 3b (a generic JDBC sink) —
see the [roadmap](docs/plans/roadmap.md). The Linux fault-injection tests (`-Plinux`) run nightly in CI.

## Setup

- JDK 25 (`export JAVA_HOME=$(/usr/libexec/java_home -v 25)` on macOS; `brew install --cask temurin@25`). EAP
  key material needs the TLS exporter API of Java 25 (ADR 0027). Newer JDKs compile it (`--release 25`), but
  palantir-java-format does not run on JDK 27 yet: format with JDK 25.
- No Docker needed for `./mvnw verify` and `-Pe2e`. Docker (Linux, or Colima on macOS) only for the image,
  compose and `-Plinux`. Details: [docs/operations/local-dev.md](docs/operations/local-dev.md),
  [docs/operations/docker.md](docs/operations/docker.md).
- Optional: `git config core.hooksPath .githooks` formats the staged Java files before each commit
  (`.githooks/pre-commit`), so a format check never fails in CI.
- Every JVM that loads Agrona/Aeron needs `--add-exports java.base/jdk.internal.misc=ALL-UNNAMED`
  (already set for tests via `${radiusward.jvm.args}` and in the `Add-Exports` manifest of runnable jars;
  add it to IDE run configurations).

## Commands

```bash
./mvnw verify                                   # build, unit + integration tests, coverage, format check
./mvnw -Pquick -T1C verify                      # the fast loop: compile + unit tests, no ITs, coverage, format check (~1 min)
./mvnw -Pquick -pl server -am verify            # the same for one module and what it depends on
./mvnw -Pcoverage verify -Dradiusward.require.docker=true   # unit + integration coverage, module floors
./mvnw spotless:apply                           # format (palantir-java-format) + license headers
./mvnw -Prelease,quick install -DskipTests      # the published jars with sources and javadoc (docs/operations/release.md)
./mvnw -pl radius-codec -am test -Dtest=VendorFixtureTest -Dsurefire.failIfNoSpecifiedTests=false
./mvnw -pl radius-codec -am test -Dtest=VendorFixtureTest -Dfixtures.update=true -Dsurefire.failIfNoSpecifiedTests=false
                                                # rewrite fixture packet: lines after editing a fixture
./mvnw -pl cluster-service -am test -Dtest=SnapshotFixtureTest -Dsnapshot.release=X.Y.Z -Dsurefire.failIfNoSpecifiedTests=false
                                                # at a release: keep its snapshot, read by every later version
./mvnw -pl sinks/postgres,server -am test -Dtest='Released*MigrationsTest' -Dmigrations.update=true -Dsurefire.failIfNoSpecifiedTests=false
                                                # at a release with new SQL migrations: freeze them
./mvnw -Pbench -pl testing/benchmarks -am package -DskipTests && java -jar testing/benchmarks/target/benchmarks.jar
./mvnw -Pe2e verify                             # end-to-end tests against separate radiusward processes
./mvnw -f testing/embedded-consumer/pom.xml verify   # radiusward-embedded from a project outside the build (after ./mvnw install)
./mvnw -Preports verify                         # also Allure results of the *IT tests (labels, steps) for the test reports
./mvnw -Pinterop verify                         # also runs against a local FreeRADIUS (brew install freeradius-server)
scripts/run-local.sh start|status|demo-failover # local 3-node cluster + 2 servers (docs/operations/local-cluster.md)
docker build -f deploy/docker/Dockerfile -t radiusward:dev .   # image (after ./mvnw install -DskipTests)
docker compose -f deploy/compose/compose.yaml up -d --wait     # compose stack (docs/operations/docker.md)
scripts/linux-tests.sh [TestClass]              # fault injection in containers (-Plinux; nightly in CI, ~2 h in full)
scripts/k8s-tests.sh [scenario ...]             # Helm chart on kind under load: leader kill, rolls, volume replaced (nightly in CI)
scripts/test-reports.sh <results> <site>        # the published Allure test reports from JUnit XML (docs/plans/test-reports.md)
scripts/bench.py [--quick] [--jmh]              # benchmark ladders, failover, JMH → one JSON (docs/testing/benchmarks.md; weekly in CI)
python3 -m unittest discover -s scripts/tests   # unit tests of the benchmark harness and pages
scripts/bench-pages.py <results> <site>         # the published benchmark pages from bench-*.json
scripts/bench-aws.sh --profile small --region <r>   # the benchmark on Amazon ECS; deletes its stacks (docs/testing/benchmarks.md)
scripts/k8s-restore.sh -n <namespace> -r <release>   # restore a Kubernetes cluster from its backup (docs/operations/backup.md)
scripts/sync-chart-monitoring.sh                # copy deploy/monitoring's dashboards and alerts into the Helm chart
java -jar tools/radclient/target/radclient.jar --help
scripts/update-dictionaries.sh <freeradius-commit-sha>   # refresh bundled dictionaries
scripts/test-images.sh list|tag|hash|inputs|platforms|ref|build [--push] <image>   # prebuilt test images (docs/testing/strategy.md#test-images)
scripts/test-images.sh mirror|mirror-pull       # the tests' Docker Hub images copied to GHCR, and pulled from there (CI)
```

## CI workflows

| Workflow | When | What |
|---|---|---|
| `ci.yml` | pushes to `main`, pull requests | build, unit + integration tests with the interop tests, e2e, coverage floors, Helm chart lint, AWS template checks, SonarCloud |
| `linux-tests.yml` | nightly, on release tags, on demand (`tests`) | fault injection in containers (`-Plinux`) |
| `k8s-tests.yml` | nightly, on release tags, on demand (`scenarios`) | the Helm chart on kind under load |
| `bench.yml` | Sundays, on demand (`steps`) | the benchmark ladders, failover and JMH |
| `bench-aws.yml` | on demand (`profiles`, `region`) | the benchmark on Amazon ECS through an OIDC role; deletes its stacks |
| `reports.yml` | after ci, linux-tests, k8s-tests, bench and bench-aws on `main`; on demand | publishes the test reports and benchmark pages to GitHub Pages |
| `test-images.yml` | when a test image's inputs change on `main`, weekly, on demand | publishes the prebuilt test images and mirrors the tests' Docker Hub images (`testing/test-images/mirror.txt`) |
| `release.yml` | pushes to `main` (`edge`) and tags | the container image, the Helm chart and the GitHub release |

Every job that runs Maven sets it up with `.github/actions/setup-maven`: Temurin, the Maven repository cache (per job,
falling back to the last one when a pom changes, our own jars left out) and Google's mirror of Maven Central asked before
Central itself, for the build and for the wrapper's Maven download, so Central's rate limit does not fail a run. Local builds use Central as before. The Helm chart job keeps the Kubernetes and Prometheus Operator schemas `kubeconform` validates against in a cache of its own (renewed when the chart changes) and tries a failed schema download again, so a hiccup of GitHub's raw downloads does not fail `main`.

Dependabot (`.github/dependabot.yml`) proposes updates of the pinned GitHub Actions and, weekly, of the Maven dependencies and plugins (minor and patch versions together, each major version on its own) and of the Dockerfiles' base images, which are pinned by digest (`eclipse-temurin:25-jre-noble@sha256:…`): a build is reproducible, and a new Java 25 patch or Ubuntu 24.04 update arrives as a pull request. Moving to another Ubuntu release or Java version is a change of its own: Dependabot ignores those.

## Modules

| Module | Purpose |
|---|---|
| `protocol` | SBE schema and generated codecs (RADIUS server ↔ cluster, snapshots) |
| `units` | Durations, sizes, lists, hex and PEM certificates and keys in settings, read alike by the server, the sinks, the identity stores and the tools; no dependencies |
| `common` | Config (properties + env), profiles, management HTTP server, non-blocking Log4j2 |
| `cluster-service` | `AccountingService` + deterministic `AccountingStateMachine`, `SessionStore`, snapshots |
| `cluster-node` | Launches a member (media driver, archive, consensus module, service, exporter, log purge) |
| `export-api` | Sink plug-in API, canonical attribute JSON, `SqlMigrations` |
| `exporter` | Committed-log reader, state-machine replica, lease, batching, plug-in loading |
| `sinks/postgres`, `sinks/file`, `sinks/radius`, `sinks/kafka` | Sinks (`radius`: accounting of proxied realms forwarded to home servers; `kafka`: one Kafka transaction per batch, a plug-in outside the image) |
| `auth-api` | Identity store and credential verifier plug-in API (`IdentityStore`, `CredentialVerifier`, `UserRecord`, `ItemParser`) |
| `stores/file`, `stores/sql`, `stores/ldap` | Built-in identity stores (users file; JDBC `radcheck` schema; LDAP/Active Directory with a bind verifier) |
| `verifiers/netlogon` | Credential verifier for Active Directory over Netlogon, pure Java (MS-CHAPv1/v2, PAP) |
| `testing/samba-ad` | Samba AD domain controller image for the LDAP and Netlogon tests |
| `testing/eapol-test` | wpa_supplicant's `eapol_test` image, with its SIM/USIM simulator, for the EAP interop tests (`EapolTestIT`, `AkaEapolIT`) |
| `testing/radsec-client` | radsecproxy, `radclient` and `eapol_test` image for the RadSec and DTLS interop test (`RadsecproxyIT`) |
| `testing/tacacs-client` | Ansible's `tacacs_plus` (Python) and a `gotacacs` program (Go) as independent TACACS+ clients, plain and over TLS, for `TacacsInteropIT` |
| `server` | NIO UDP agent, cluster client agent, NAS registry, response cache, event keys |
| `distribution` | `radiusward.jar`: `cluster-node`, `server`, `cluster-backup`, `cluster-restore`, `radclient`, `admin`, `probe`, `cluster-tool` |
| `testing/test-harness` | `LocalCluster` (and its builder), `DevCluster`; `FakeNas` and `AccountingRequest` for tests that send accounting |
| `testing/test-support` | `Reports` (steps for the published reports), `Await` (waiting in tests, [strategy](docs/testing/strategy.md#waiting-in-tests)), `Ports`, `ShippedConfig` (the shipped configuration files and Compose environment, for tests that read them), `DockerRequirement` and `Postgres` (Docker-backed tests, [strategy](docs/testing/strategy.md#docker-and-postgresql-in-tests)): for every module's tests, without dependencies on radiusward |
| `testing/test-peers` | `TestPki` (a throwaway CA: server and client certificates with EC or RSA keys, an intermediate CA, any validity, CRLs, an OCSP responder) and fake RADIUS peers that answer accounting over UDP, TCP, TLS and DTLS (`UdpResponder`, `StreamResponder`, `DtlsResponder`), for every module's tests |
| `testing/test-images` | `TestImages`: the prebuilt test images from GHCR, built locally when not published |
| `testing/interop-debs` | the interop tests' server packages as `.deb` files for CI, installed without a package mirror |
| `testing/e2e-tests` | Process-based end-to-end tests (`-Pe2e`) |
| `testing/linux-tests` | Fault injection in containers with Testcontainers and LazyFS (`-Plinux`) |
| `radius-dictionary` | Dictionary model + FreeRADIUS-format parser (v3 + v4 subset), strict/lenient modes, `dictionary.d` overrides |
| `radius-dictionary-freeradius` | Bundled FreeRADIUS dictionaries (CC BY 4.0, unmodified, pinned commit) — resources only |
| `radius-codegen` | Generates constants classes and `AccountingAttributeExtractor` from the dictionaries |
| `radius-codec` | Zero-allocation packet view, attribute cursor, encoder, authenticators, Accounting-Response builder, Access-Request credentials (PAP, CHAP) and Access replies; generated `io.radiusward.radius.codec.attributes` |
| `tacacs-codec` | Zero-allocation TACACS+ codec (RFC 8907): header, authentication, authorization and accounting bodies with their arguments, the obfuscation pad, encoders ([plan](docs/plans/tacacs-plus.md)) |
| `client` | `radiusward-client`: `RadiusClient` (UDP, TCP and RadSec, retransmission, verified answers; PAP, CHAP, MS-CHAPv2, EAP, accounting, Status-Server), `TacacsClient` (TACACS+ over TLS or plain: every login method, authorization, accounting), `PacketBuilder` (signed requests and replies) and `Credentials`, for developers' tests and every module's tests ([strategy](docs/testing/strategy.md#packets-in-tests)) |
| `eap` | `radiusward-eap`: EAP primitives shared by the server and the client's supplicant: `EapPacket`, the EAP-TLS peer and framing with the MSK derivation (`EapTlsPeer`, `EapTlsFormat`), MS-CHAP, PEAP crypto-binding, TTLS AVPs, TEAP keys, P-256, MILENAGE and SIM/AKA |
| `embedded` | `radiusward-embedded`: `EmbeddedRadiusward`, radiusward inside a JVM for development and tests (one member, one RADIUS server, the developer's own stores and sinks); not for production |
| `junit` | `radiusward-junit`: `@Radiusward` and `RadiuswardExtension`, an embedded radiusward per test class or test with the server and its clients as parameters |
| `bom` | `radiusward-bom`: the versions of every published artifact; no parent, so it pins only radiusward's own artifacts |
| `testing/embedded-consumer` | a developer's Maven project outside the build that uses the published `radiusward-embedded` and `radiusward-junit` (CI's e2e job) |
| `tools/radclient` | CLI test client (`acct`, `auth`, `replay`, `decode [--fixture]`, `load` with an optional Access-Request mix, `tacacs login\|author\|acct\|load`), executable jar |
| `tools/admin-cli` | `AdminClient`; `admin state`, `verify-acks` (acknowledged events vs replicated state), `sinks`, `resync`, `activate-version`, `export-schema`, `verify-export`, `disconnect`, `coa`, `tacacs-check` (a dry run of the TACACS+ rules) |
| `testing/benchmarks` | JMH, only with `-Pbench` |
| `testing/coverage` | Aggregate coverage report and module floors, only with `-Pcoverage` |

## Project rules

- **No allocation on the hot path.** Receive → validate → verify → extract → respond uses flyweights over
  `DirectBuffer`, primitive collections, no `String`/boxing/lambdas capturing per packet.
  `HotPathAllocationIT` enforces it; keep it green and extend it when the hot path grows.
- **Return status codes, don't throw, for bad input.** Malformed packets are silently discarded (RFC 2865 §3).
- **State-machine rule changes are versioned:** a change to how an event is applied raises
  `AccountingStateMachine.STATE_VERSION` and keeps the old rule behind `machine.atLeast(n)`; the cluster activates
  it once every member runs it ([ADR 0005](docs/adr/0005-log-determinism-versioning.md)).
- **Determinism in the cluster service (Phase 1+):** cluster time only, no I/O, no randomness, no wall
  clock, no iteration over hash-ordered collections that affects output. `DeterminismRulesTest` fails the build on the usual
  ways to break it (wall clock, randomness, environment, file and network I/O, `java.util` hash collections).
- **ACK boundary:** an Accounting-Response is sent only after the cluster reports the command committed.
  There is no Accounting-Reject; on failure stay silent.
- **Sinks** implement insert-if-absent events and update-only-if-newer sessions and contain no RADIUS logic
  ([writing-a-sink.md](docs/sinks/writing-a-sink.md)); tests that need Docker skip locally and fail in CI
  (`-Dradiusward.require.docker=true`).
- **Dependencies:** plain JDBC, never Hibernate/an ORM; plain NIO `DatagramChannel`, never Netty.
  The Maven enforcer bans both. Discuss any new runtime dependency before adding it. Optional integrations with heavy
  dependencies (the Kafka sink) ship as plug-ins outside the image and `radiusward.jar`
  ([ADR 0069](docs/adr/0069-kafka-sink.md)).
- **Logging (Phase 1+):** Log4j2 async loggers; never log per packet on the hot path, never block the
  logging thread; parameterized, garbage-free calls only.
- **Docker stays optional for development:** `./mvnw verify` and `-Pe2e` never need it (their tests that use a
  container skip without Docker and must run in CI, `-Dradiusward.require.docker=true`); only the image, compose and
  `-Plinux` do. Container and durability changes come with a `linux-tests` scenario.
- **Configuration** goes through `Config` (properties + `RADIUSWARD_*` env); document new keys in
  `docs/configuration.md`. Read values with its checked readers (`atLeast`, `integer(key, default, min, max)`, `port`,
  `positive`, `choice`, `choices`, `namesWhere`) rather than checking them by hand, so every key reports a bad value the
  same way; plug-ins have `bool` and `integer` on `StoreContext` and `SinkContext`. `debug.*` keys only work with
  `debug.enabled=true`.
- **RADIUS servers never block:** full rings or tables drop a datagram (the NAS retransmits); a stream connection
  (RadSec, TCP) whose packet finds them full stops being read until there is room, since its NAS does not resend on
  the connection (RFC 6613 §2.6.1) — the thread goes on with every other connection. Never answer without a commit.
- **Dictionaries:** only FreeRADIUS files carrying the CC BY 4.0 header; never edit them by hand —
  use `scripts/update-dictionaries.sh`. Keep `NOTICE` / `THIRD-PARTY-LICENSES.md` in sync.
- **Generated code** lives in `target/generated-sources`, is never committed, and is driven by
  `radius-codec/src/main/codegen/hot-attributes.txt` (at most 64 fields until the presence mask is widened).
- **Every source file** carries the SPDX header (`./mvnw spotless:apply` adds it).
- **Tests with every change.** Coverage floors: `radius-codec` 90 % (generated code excluded), `tacacs-codec` 90 %,
  `radius-dictionary` 90 % in `./mvnw verify`; per module over unit + integration tests in
  `testing/coverage/floors.properties` (`-Pcoverage`, CI). Raise a floor when its module gains tests, never lower it.
- **Docs are part of the change:** update the relevant README / ADR / doc in the same commit; new
  decisions get an ADR.

## Conventions

- Java 25 language level, `io.radiusward` package root, palantir-java-format.
- Tests: JUnit 5 + AssertJ; jqwik for property-based fuzzing; `*IT` classes run under Failsafe
  (no JaCoCo agent — allocation measurements).
- Fixtures: `radius-codec/src/test/resources/fixtures/<vendor>/<event>.fixture` (format in
  [docs/testing/strategy.md](docs/testing/strategy.md)); currently synthetic.

## Submitting changes

1. Run `./mvnw spotless:apply verify` before pushing.
2. Commits: imperative subject line, explain the why in the body.
3. By contributing you agree that your contribution is licensed under the Apache License 2.0.

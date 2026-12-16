# Roadmap

| Phase | Scope | Runs on | Status |
|---|---|---|---|
| **0** | Repo, build, CI; RADIUS codec; FreeRADIUS dictionaries + parser; code generation; vendor fixtures; allocation test + JMH; radclient; docs, ADRs, contributor guide | local | ✅ done ([report](phase-0.md#phase-0-report)) |
| **1** | SBE protocol; Aeron Cluster (3 local nodes) with AccountingService, per-session dedup, snapshots; RADIUS server (NIO UdpAgent, response cache, ClusterClientAgent); NAS registry; in-JVM harness, dev mode, `run-local.sh`; e2e tests (`-Pe2e`): ACK-after-commit, kill -9 failover, retransmit + cross-server dedup, node restart | local, no Docker | ✅ done ([plan + report](phase-1.md)) |
| **2** | One container image, docker-compose; failover without NAS retransmissions; Linux fault-injection tests (power loss with LazyFS, partition, full disk, overload at 2M sessions in 1 GiB); latency and memory measured; CI e2e, nightly linux tests, release workflow (GHCR, amd64 + arm64) | Docker | ✅ done ([plan + report](phase-2.md#phase-2-report)) |
| **3** | Exporter tailing the log; sink SPI (stable `export-api`); Postgres sink (COPY + ON CONFLICT) and file sink, lag policy, log purge, Prometheus metrics; Testcontainers | Docker | ✅ done ([plan + report](phase-3.md#phase-3-report)) |
| **3b** | Kafka sink, a plug-in outside the image ([ADR 0069](../adr/0069-kafka-sink.md)); then a generic JDBC sink with dialects for the relational databases below | Docker, Kubernetes | Kafka sink ✅ done ([plan](kafka-sink.md)); the generic JDBC sink after TACACS+ |
| **4** | Helm chart (StatefulSet, PDB, anti-affinity, UDP LB with source IP preservation), systemd units, observability dashboards, chaos and load tests, ClusterBackup / DR runbooks | Kubernetes, bare metal | ✅ done ([plan + report](phase-4.md#phase-4-report)) |
| **5** | Authentication and authorization (identity stores, Active Directory, EAP-TLS/PEAP/TTLS/TEAP/pwd), Simultaneous-Use through the cluster, RadSec, DTLS, CoA/Disconnect, proxying with accounting forwarded to home servers (`radius` sink); EAP-SIM/AKA/AKA′ with local SIM keys | local, Docker | ✅ done: 5.1–5.36 ([plan](phase-5-auth.md)), 5.37–5.41 ([SIM/AKA plan](eap-sim-aka.md)) |
| **E** | radiusward as a library for development and tests: `radiusward-embedded` (one member, one RADIUS server in the developer's JVM), JUnit 5 extension, test client, BOM; every module on Maven Central under `io.radiusward` | GitHub Packages, then Maven Central | ✅ E1–E6 done: `0.1.0` published 2026-11-30 ([plan](embedded.md), [ADR 0068](../adr/0068-embedded-radiusward-and-maven-central.md)); E7, Maven Central, waits for the domain, a Central Portal account and a signing key |
| **T** | TACACS+ for device administration: authentication, command authorization, accounting through the cluster; over TLS 1.3 | local, Docker, Kubernetes | ✅ done ([plan](tacacs-plus.md), [ADR 0070](../adr/0070-tacacs-plus.md), [operators' guide](../tacacs.md)) |
| **H** | An HTTP identity store and credential verifier: a fixed JSON contract with every request attribute, vendor-specific ones included, and reply items for any attribute, so services that are not Java plug-ins decide who connects | local, Docker | accepted: [ADR 0073](../adr/0073-http-identity-store.md), steps H1–H7; next |
| **V** | Virtual RADIUS servers split by ports: their own NAS clients, secrets, stores, EAP and certificates, sessions keyed by virtual server; from the file or a configuration database written through an API | local, Docker, Kubernetes | accepted: [ADR 0074](../adr/0074-virtual-servers.md), steps V1–V6; V1 done (file-defined virtual servers on their own UDP ports), V2a done (authentication settings of their own), V2b done (proxy realms of their own), V2c done (secret rotation with an overlap), V3 done (users kept apart in the cluster), V4a done (named in the authentication log and traces), V4b done (and in accounting records), V4c done (API tokens of their own), V5a done (UDP ports added, removed and moved by a reload), V5b done (RadSec and TCP listeners of their own), V5c done (DTLS sockets of their own), V5d done (TACACS+ listeners of their own), V5e done (the chart's virtual servers and exposed ports), V6a done (virtual servers read from the configuration database), V6b–V6d done (sealed catch-all secrets, the write API, port state rows) — ADR 0074 complete |

**Releases:** `0.1.0-rc.1` (2026-11-11), `0.1.0-rc.2` (2026-11-20), `0.1.0` (2026-11-30), `0.2.0` (2026-12-05, the
Kafka sink), `0.3.0` (2026-12-08, the bounded sweep and less allocation in the RADIUS servers, EAP and the exporter), `0.4.0`
(2026-12-10, one implementation where there were several, strict settings and their fixes), `0.5.0` (2026-12-11,
TACACS+ for device administration):
the container image, the Helm chart, `radiusward.jar` and the libraries for developers
([releases](https://github.com/radiusward/radiusward-server/releases), [release.md](../operations/release.md)).

Alongside the phases: benchmarks, weekly on GitHub and on demand on AWS ([plan](benchmarks.md),
[ADR 0066](../adr/0066-benchmarks.md)); published test reports for the integration, end-to-end, fault-injection and
Kubernetes suites ([plan](test-reports.md), [ADR 0064](../adr/0064-test-reports.md)); the documentation for operators
and developers at [radiusward.com](https://radiusward.com/docs/).

**Watching:** EAP-FIDO, logins to Wi‑Fi and wired 802.1X with a passkey or FIDO2 key instead of a password
([draft-ietf-emu-eap-fido](https://datatracker.ietf.org/doc/draft-ietf-emu-eap-fido/)). The draft has had no revision
since March 2025 and has expired, and no mainstream operating system has a supplicant for it; it becomes a plan when
there is a client to use it. Until then, logins without a password are EAP-TLS with client certificates (done).

State-machine versions are gated since 2026-11-09 ([ADR 0005](../adr/0005-log-determinism-versioning.md)): version 5 is
the baseline of the first release; every later rule change gets a new version and `atLeast(n)`, activated by the
cluster once all members run it. Version 10 is current (TACACS+ accounting and the export-lag guard).

## Sinks

Every target is a plug-in behind the same `AccountingSink` SPI ([ADR 0007](../adr/0007-sink-spi-lag-policy.md)):
the exporter core does reading, batching, retry, checkpoints, failover and lag for all of them; a sink only
writes a batch durably and must be **idempotent by `event_id`** (writing an event twice changes nothing).
Deployments usually run one sink; several at once are supported, each holding the log until it has caught up.

Built in: `postgres` (Phase 3), `file` (JSON lines, Phase 3), `radius` (accounting of proxied realms forwarded to
their home servers, Phase 5). As a plug-in: `kafka` (Phase 3b).

**Drivers are not bundled unless their licence allows it** (the image is Apache-2.0). Other sinks ship as
separate plug-ins; the operator adds the plug-in and the driver to `plugins/`. Sinks with heavy dependencies stay
outside the image even when their licence would allow it, as the Kafka sink does
([ADR 0069](../adr/0069-kafka-sink.md)): a zip on every release, and an image the Helm chart copies it from.

### Relational databases

| Database | Phase | Sink | Idempotent write | Fast path | JDBC driver (licence) | Bundled |
|---|---|---|---|---|---|---|
| PostgreSQL 16+ | 3 | `postgres` (built in) | `INSERT … ON CONFLICT DO NOTHING` | binary `COPY` into staging | pgjdbc (BSD-2-Clause) | yes |
| MySQL 8+ / MariaDB 10.6+ | 3b | `jdbc`, dialect `mysql` | `INSERT IGNORE` / `ON DUPLICATE KEY UPDATE` | multi-row `INSERT`, `rewriteBatchedStatements` | MariaDB Connector/J (LGPL-2.1) for both; MySQL Connector/J is GPL-2.0 + FOSS exception | no |
| Microsoft SQL Server 2019+ / Azure SQL | 3b | `jdbc`, dialect `sqlserver` | `MERGE` / insert where not exists | bulk copy into staging, then `MERGE` | mssql-jdbc (MIT) | possible |
| Oracle 19c+ | 3b | `jdbc`, dialect `oracle` | `MERGE` or `IGNORE_ROW_ON_DUPKEY_INDEX` | array insert into staging, then `MERGE` | ojdbc (Oracle Free Use Terms) | no |
| IBM Db2 11.5+ (LUW) | 3b | `jdbc`, dialect `db2` | `MERGE` | array insert into staging, then `MERGE` | IBM Data Server Driver (IBM licence) | no |
| Firebird 4+ | 3b | `jdbc`, dialect `firebird` | `UPDATE OR INSERT … MATCHING` / `MERGE` | batched `INSERT` | Jaybird (LGPL-2.1) | no |
| SQLite 3 | 3b | `jdbc`, dialect `sqlite` | `INSERT OR IGNORE` | one transaction per batch, WAL mode; single writer, for small sites and labs | sqlite-jdbc (Apache-2.0) | possible |

Compatible databases reuse an existing dialect after a test run: **CockroachDB, YugabyteDB, TimescaleDB,
Citus** (PostgreSQL protocol; `COPY` support differs), **TiDB, Percona Server, Amazon Aurora** (MySQL or
PostgreSQL), **Amazon RDS / Azure Database / Cloud SQL** (managed PostgreSQL, MySQL, SQL Server).

Candidates not yet scheduled (relational and analytical): SAP HANA, Informix, H2 (tests only), and the
warehouses ClickHouse, Snowflake, Amazon Redshift, Google BigQuery, which want large batch loads instead of
row inserts.

### Streams and NoSQL

| Target | Phase | Idempotency | Notes |
|---|---|---|---|
| Apache Kafka (and Redpanda, Amazon MSK, Azure Event Hubs via the Kafka protocol) | 3b, ✅ done (plug-in) | one Kafka transaction per batch with its checkpoint; key = session, `event_id` in a header; consumers read committed, keep the newest session and deduplicate events ([ADR 0069](../adr/0069-kafka-sink.md), [plan](kafka-sink.md)) | recommended hub when several systems need the data: export once, consume many times |
| Apache Pulsar, NATS JetStream, RabbitMQ streams | later | message id / dedup window = `event_id` | |
| Apache Cassandra / ScyllaDB | later | primary key `event_id`; rewriting the same row is harmless (no `IF NOT EXISTS`) | unlogged batches per partition |
| Amazon DynamoDB | later | `PutItem` with `attribute_not_exists(event_id)` or identical overwrite | `BatchWriteItem` (25 items) |
| MongoDB | later | `_id` = `event_id`, unordered `insertMany`, duplicate-key errors ignored | |
| Elasticsearch / OpenSearch | later | document id = `event_id` | bulk API; for search and dashboards |
| Object storage (S3, GCS, Azure Blob) as Parquet / JSON lines | later | file names by log position range | archive and data lakes |

## Mobile networks

radiusward's place in a mobile network: the RADIUS server of a private LTE or 5G network, and SIM logins to Wi‑Fi.

| Piece | Status | Notes |
|---|---|---|
| EAP-SIM, EAP-AKA and EAP-AKA′ with local SIM keys (Wi‑Fi offload) | ✅ done (5.37–5.41, [ADR 0061](../adr/0061-eap-sim-aka.md)) | MILENAGE computed locally, the sequence number replicated in the cluster |
| RADIUS from mobile data gateways: GGSN (3G), P-GW on SGi (LTE), SMF on N6 (5G), 3GPP TS 29.061 and TS 29.561 | works as with any RADIUS client; candidate: fixtures and a guide | the 3GPP and 3GPP2 dictionaries are bundled; next are vendor fixtures of a gateway's Access-Request and accounting (IMSI, MSISDN, Charging-Id, RAT type) and an operators' page for a private LTE/5G core |
| Policy per APN or DNN (`Called-Station-Id`) | candidate | allowed users and reply items per APN; today replies are per user |
| SIM keys from an external HSS or UDM: a Diameter SWx client (LTE) or the 5G UDM's HTTP API | candidate, when a user needs it | today the keys live in radiusward's identity stores; a mobile operator keeps them in its HSS |
| PDSN (CDMA2000, 3GPP2) | works as with any RADIUS client; nothing specific planned | CDMA networks are nearly all switched off |

**Not planned:** Diameter server roles, which make up an LTE core's subscriber, policy and charging systems: HSS
(S6a, SWx, Cx), PCRF (Gx, Rx) and online and offline charging (Gy, Ro, Rf). Open-source cores already provide them,
and 5G replaces most of them with HTTP services. Nor billing for virtual mobile operators (MVNO): rating of data,
voice and SMS, roaming charging, SMPP and USSD.

Open questions: cloud load balancers verified only in a cloud account (MetalLB is tested nightly, [ADR 0062](../adr/0062-members-and-gateways-on-kubernetes.md)); Maven Central publishing (E7 above).

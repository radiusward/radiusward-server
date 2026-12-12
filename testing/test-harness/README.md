# test-harness

Runs radiusward inside one JVM.

- `LocalCluster` — N cluster members and M RADIUS servers on loopback with temp directories and free ports;
  `LocalCluster.start(dir, members, servers)` or `LocalCluster.builder(dir)` for other settings (export, snapshot
  interval, ...); `awaitLeader()`, `stopNode(i)`, `startNode(i)`, `startServer(...)`, `awaitServersConnected()`,
  `awaitConverged()`, `admin()`.
- `admin()` returns an `AdminClient` (module `tools/admin-cli`): `StateQuery` / `SessionQuery` through the
  cluster log.
- `FakeNas` — a NAS on one loopback UDP socket, so a retransmission comes from the same source port: `exchange`,
  `ack`, `reply`.
- `AccountingRequest` — signed Accounting-Requests for tests: `AccountingRequest.of(1, START).session("s-1").build()`.
- `DevCluster` — dev mode with the same ports as `scripts/run-local.sh` (IntelliJ: `.run/DevCluster.run.xml`).

Its own tests run the whole stack in one JVM:

- `LocalClusterIT`: all vendor fixtures through a RADIUS server, retransmit via the other RADIUS server, leader loss,
  snapshot + full restart, load through both RADIUS servers.
- TACACS+: `TacacsAccountingIT`, `TacacsInteropIT`; EAP and SIM: `AkaEapolIT`, `SimSupplicantIT`, `SqnIT`.
- CoA and Disconnect: `CoaIT`, `StoreSweepIT`; RadSec, DTLS and TCP: `RadsecAccountingIT`; proxying:
  `ProxyAccountingIT`; simultaneous use: `SimultaneousUseIT`; sessions: `SessionIdentityIT`.
- Sweeps and expiry: `ServiceHousekeepingIT`, `MassExpiryIT`.
- Export: `ExporterIT`, `PostgresExportIT`, `LogReplicaSpikeIT`; purge: `LogPurgeIT`; seeding and backup:
  `ClusterSeedIT`, `ClusterBackupIT`.
- Plug-ins given in code: `InCodePluginsIT`; monitoring configuration: `MonitoringConfigTest`.

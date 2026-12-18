# linux-tests

Fault injection in Linux containers with Testcontainers ([ADR 0016](../../docs/adr/0016-fault-injection-tests.md)).
Uses the release image `radiusward:dev`, a test image `radiusward-test:dev` for the members (LazyFS,
iptables; [docker/Dockerfile.test](docker/Dockerfile.test)), a systemd image `radiusward-systemd:dev` with the
units of `deploy/systemd` ([docker/Dockerfile.systemd](docker/Dockerfile.systemd)) and the configuration files of
`deploy/compose`. Both are built per run on prebuilt bases from `ghcr.io/radiusward/radiusward-test-images`
(`linux-test-base`, `systemd-base`: [Dockerfile.test-base](docker/Dockerfile.test-base),
[Dockerfile.systemd-base](docker/Dockerfile.systemd-base); [test images](../../docs/testing/strategy.md#test-images))
and only add the jar, so a run installs no packages. In CI, *Run workflow* on `linux-tests` takes a `tests` input to run single classes.

```bash
scripts/linux-tests.sh                    # builds jar + images, runs everything (about 2 hours)
scripts/linux-tests.sh PowerLossIT        # one class
SKIP_BUILD=1 scripts/linux-tests.sh ...   # reuse the images
LINUX_TESTS_ARGS="-Dradiusward.outage.minutes=3 -Dradiusward.purge.minutes=8" scripts/linux-tests.sh   # shorter
```

| Test | Scenario | Proves |
|---|---|---|
| `PowerLossIT` | data on LazyFS; all three members lose power under load | fsync level 2: every acknowledged event survives; level 0 (control) loses them |
| `PartitionIT` | leader cut off from both followers (iptables) | minority never acknowledges; old leader rejoins as follower; nothing lost |
| `DiskFullIT` | leader's data directory (tmpfs) filled under load | not ready below `cluster.disk.min.free`; full disk stops the member; replacement catches up; nothing lost |
| `OverloadIT` | 2M sessions, 48k requests/s offered, 1 GiB members (exporting to PostgreSQL), 384 MiB RADIUS servers | no OOM kill, memory below the limits, RADIUS servers shed load, consistent afterwards |
| `IdleExpiryIT` | 2M sessions opened in ~3 minutes and left alone, 4-minute idle timeout, 1 GiB members exporting to PostgreSQL (ADR 0072) | every session closed by bounded sweeps, no member stops or is OOM-killed, memory below the limits, export caught up, 2M closed sessions in PostgreSQL |
| `FailoverTimingIT` | leader `kill -9` at ~2k requests/s | 0 retransmissions, worst ACK < 3 s |
| `ComposeSmokeIT` | the shipped `deploy/compose` stack; the README's and radiusward.com's walk-through step by step (quickstart, first authentication, failover demo) on a copy of it | healthy, both RADIUS servers acknowledge, `/metrics`; every documented step gives what its page shows: the duplicate counted once on every member, the session in PostgreSQL, PAP/CHAP/MS-CHAPv2 accepted, the reject, no answer to a wrong secret, the access counts, a user added and reloaded, `lost=0` twice |
| `MonitoringConfigIT` | `promtool` on `deploy/monitoring` | alert rules and scrape config valid |
| `PostgresOutageIT` | PostgreSQL down under load (`radiusward.outage.minutes`, default 30) | ACKs continue, backlog drains, every acknowledged session in the database |
| `KafkaExportFailoverIT` | the member exporting to Kafka killed under load (the release's plug-in zip on the members, a Kafka container) | ACKs continue, another member takes the sink with a newer epoch, every acknowledged session in Kafka and equal to the cluster (`verify-export` through the plug-in) |
| `TacacsFailoverIT` | TACACS+ accounting from devices (`radclient tacacs load`, plain TACACS+ on port 49) to both RADIUS servers, the leader killed under it, exporting to PostgreSQL (ADR 0070) | every record acknowledged in the end and in `tacacs_accounting` exactly once (`verify-export --tacacs-ack-log`); the run sent again is all duplicates, nothing committed anew |
| `ExportLagBlockIT` | required sink, `maxLag` 30 s, PostgreSQL down | `EXPORT_LAG` stops ACKs, they resume after catch-up, nothing acknowledged missing |
| `DetachIT` | optional sink, `maxLag` 20 s | detached without blocking ACKs, re-attaches, the lease stays put |
| `ExportThroughputIT` | backlog of 90 s at 3k requests/s per storage variant, drain timed from the first rows written by the exporter's own counters | log drains faster than it grew; rows/s, MB/s, bytes per row |
| `PurgeIT` | steady load (`radiusward.purge.minutes`, default 60), snapshots every minute | archive bounded, nothing acknowledged missing |
| `UpgradeFromReleaseIT` | members, RADIUS servers and the PostgreSQL export on the previous release's image (`radiusward.previous.image`, now 0.5.0) with sessions, snapshots and rows; each member replaced in turn by the build under test (followers first, the leader last, same data volume), then each RADIUS server, under load | nothing acknowledged before or during the upgrade missing from the state or PostgreSQL; the release's events sent again are duplicates; the new state version active |
| `SystemdFailoverIT` | systemd as PID 1, the shipped units: leader's member SIGKILLed, a follower stopped and started, a RADIUS server reloaded, another stopped (drain) | `Restart=on-failure` brings the member back, a stop ends `inactive`, the draining RADIUS server is not ready, nothing acknowledged missing, every unit `active` again |
| `ConfigDatabaseOutageIT` | the configuration database (PostgreSQL) stopped while a virtual server written through the API runs | the virtual server keeps answering its NAS, `/state` says the database cannot be read, writes get 503; once it is back a deletion reaches both RADIUS servers |

`ContainerCluster` is the harness: static addresses, `kill`, `restart`, `powerLoss`, `isolate`/`heal`, `upgrade` (a
release container replaced by the build under test), `awaitLeader`, `awaitConverged`, `tacacsLoad` and
`verifyTacacsExport` (with `Options.tacacs()`), `stopPostgres`/`startPostgres`, `psql`, `sinks`,
`awaitExportCaughtUp`/`awaitExportLagBelow`, `verifyExport`, `verifyKafkaExport`, `memory` (cgroup), `oomKilled`,
`metrics`, `state`, `load`, `verifyAcks`; with `Options.systemd(true)` the containers boot systemd and the harness
enables the units (`systemctl`, `unitState`, `unitRestarts`; logs from the journal). Clients run in a tools container
inside the network. Container logs end up in `target/container-logs/<test>/`.

Needs privileged containers and `/dev/fuse` (Linux, Colima, GitHub runners). The compose stack uses the same
subnet; stop it first.

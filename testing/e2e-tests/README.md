# e2e-tests

End-to-end tests against separately started `java -jar radiusward.jar` processes (3 members, 2 RADIUS servers,
free ports, real `kill -9`). Only built with the `e2e` profile:

```bash
./mvnw -Pe2e verify
```

Ports are chosen below the ephemeral ranges (cluster 20000–32205, management and RADIUS 10000–19999): a port
taken from the ephemeral range and checked free could be reused by another process's client socket before the
member binds it. A member that does not become ready or a missing leader fails with the last lines of the process
logs in the message, since the temp directory is not kept in CI.

| Test | Scenario |
|---|---|
| `AckAfterCommitIT` | no ACK without a majority; after recovery the retransmit is acknowledged and applied once |
| `AuthWithoutMajorityIT` | without a majority logins go on (accept, reject) while accounting waits; a user with Simultaneous-Use is answered once a majority is back |
| `LeaderFailoverIT` | `kill -9` of the leader under 2 RADIUS servers' load: every acked event is in the replicated state |
| `RetransmitIT` | RADIUS server cache hit; new Identifier + Acct-Delay-Time via the other RADIUS server is a cluster duplicate |
| `ServerFailoverIT` | RADIUS server dies after commit (debug response delay); retry via the other RADIUS server is a duplicate |
| `NodeRestartIT` | follower killed with -9 restarts right away and catches up |
| `SnapshotRestoreIT` | `cluster-tool snapshot`, restart all members, old events are still duplicates |
| `AccountingOnOffIT` | Accounting-On closes the NAS's sessions |
| `RollingUpgradeIT` | members restarted one by one with a release knowing a newer state version: activated automatically when the last one runs it, same digest everywhere; a member rolled back afterwards stops |
| `DevicesBehindNatIT` | NAS entry with `identity = nas-identifier`: two access points with the same Acct-Session-Id are two sessions; an Accounting-On stops only the rebooted one's |
| `VendorFixturesIT` | all 33 vendor fixtures acknowledged and replicated |
| `ConfigReloadIT` | SIGHUP to a RADIUS server whose NAS entry named the wrong address and now names the right one: the NAS is answered after the reload, the process keeps running |
| `KafkaPluginIT` | the release's Kafka plug-in zip in `export.plugins.dir` of members started from `radiusward.jar`: the sink type is found and opened, the Kafka client logs into the member's log (no broker needed) |
| `CoaAcrossServersIT` | a session accounted through one RADIUS server is disconnected through the other's API |
| `LeaderRestartIT` | the leader restarts and is elected again before the others notice: the RADIUS servers connect again and accounting goes on |
| `RadsecFailoverIT` | a RADIUS server killed under RadSec load: waiting requests go through the other, nothing acknowledged is lost |
| `TacacsFailoverIT` | `kill -9` of the leader under TACACS+ accounting: every record acknowledged in the end and committed once |
| `VirtualServersIT` | virtual servers with their own ports, NAS entries and users; one added by SIGHUP; a NAS that is not its entry gets no answer |
| `VirtualServersDatabaseIT` | a virtual server written through one RADIUS server's API serves on both, survives a restart, and is deleted from both (PostgreSQL: skipped without Docker, required in CI) |

Process logs of failed tests stay in their temp directory (path in the failure message).

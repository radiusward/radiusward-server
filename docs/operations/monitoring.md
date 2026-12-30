# Monitoring

Every member and RADIUS server serves `/metrics` in the Prometheus text format on its management port (9090 in the
container image), next to `/health`, `/ready` and `/state`. It is written from counters the components keep
anyway — no client library, nothing computed per packet.

```bash
curl -s http://127.0.0.1:9090/metrics      # a member (local: scripts/run-local.sh, ports 9090-9092)
docker compose -f deploy/compose/compose.yaml --profile monitoring up -d --wait
# Prometheus http://127.0.0.1:9095 (rules loaded), Grafana http://127.0.0.1:3000 (dashboards tagged "radiusward")
docker compose -f deploy/compose/compose.yaml run --rm tools load --server server-a:1813,server-b:1813 \
    --secret testing123 --sessions 300 --rate 100 --duration 5m --access-rate 40   # traffic for the dashboards
```

## Dashboards

`deploy/monitoring/grafana/dashboards` holds six Grafana dashboards that link to each other and share the variables
data source, namespace (Kubernetes), member and server:

| Dashboard | Shows |
|---|---|
| **radiusward · overview** | one screen: leader, members reporting, RADIUS servers connected, Accounting-Responses and Access-Accepts per second, reject ratio, export lag, lowest disk, first certificate expiry, top reject causes, firing alerts |
| **accounting and cluster** | events, RADIUS server packets, pending commits, problems, sessions, leader and elections, snapshots, state version, log on disk and purge floor, export lag, rows, batches, errors and the exporting member |
| **authentication** | Access-Requests by result, drops, reject causes, workers in flight, EAP outcomes and success ratio by method, TLS resumptions, certificate expiry, identity store look-ups and latency (p50/p95/p99), verifiers, Simultaneous-Use, SIM sequence numbers, CoA, authentication log |
| **transports and proxying** | RadSec, DTLS and TCP, each virtual server's connection pools (used %, refused, open against slots), dynamic NAS entries, proxied requests and home servers alive, inner-tunnel proxying, CoA relay |
| **TACACS+** | device administration ([ADR 0070](../adr/0070-tacacs-plus.md)): connections by transport, refused connections, broken packets (a wrong key, a wrong minor version), logins and those not decided, authorizations and the denied share, accounting records committed, duplicates and refused, the TACACS+ certificate's expiry and reloads |
| **resources** | heap, direct memory, GC, threads, uptime, dropped log messages; on Kubernetes container memory against the limit and CPU throttling (cAdvisor, kube-state-metrics) |

On Kubernetes the Helm chart ships the same dashboards and alerts as ConfigMaps for the Grafana sidecar and a
PrometheusRule ([kubernetes.md](kubernetes.md)). Panels of features that are not configured stay empty. Grafana provisions them from the directory (compose mounts it;
any Grafana can import the JSON files). `MonitoringConfigTest` checks that every metric they and the alert rules use
is exported and every exported metric is documented below.

OpenTelemetry users (Datadog, New Relic, Grafana Cloud …) let an OpenTelemetry Collector scrape `/metrics` with
its Prometheus receiver; radiusward needs no OpenTelemetry SDK.

## Metrics

Names carry the unit (`_bytes`, `_seconds`); counters end in `_total`. Members are labelled `member`, RADIUS servers
`server`, sinks `sink`.

### Cluster member

| Metric | Type | Meaning |
|---|---|---|
| `radiusward_cluster_leader` | gauge | 1 on the leader |
| `radiusward_cluster_leader_member` | gauge | member id of the current leader, -1 while unknown |
| `radiusward_cluster_leadership_terms_total` | counter | leadership term id; increases with every election |
| `radiusward_cluster_log_position_bytes` | gauge | log position of the last accounting entry applied |
| `radiusward_accounting_events_total{outcome}` | counter | `applied`, `duplicate`, `stale`, `rejected` |
| `radiusward_accounting_export_lag_rejections_total` | counter | accounting not acknowledged because a required sink was over its `maxLag` |
| `radiusward_state_version{kind}` | gauge | state-machine version: `active` in the cluster, `supported` by this member's release, `lowest_supported` by all members (0 while one has not reported) ([ADR 0005](../adr/0005-log-determinism-versioning.md)) |
| `radiusward_state_version_held` | gauge | 1 while `cluster.version.hold` keeps a supported version off |
| `radiusward_nas_identity_mismatches_total` | counter | accounting from a RADIUS server whose `nas.<name>.identity` differs from the entry's first one seen — configure every RADIUS server alike ([ADR 0019](../adr/0019-nas-device-identity.md)) |
| `radiusward_sessions{state}` | gauge | `active`, `stopped` sessions in the replicated state |
| `radiusward_snapshots_total` | counter | snapshots taken |
| `radiusward_egress_dropped_total` | counter | replies to RADIUS servers given up under back pressure |
| `radiusward_disk_free_bytes`, `radiusward_disk_min_free_bytes` | gauge | data directory free space and `cluster.disk.min.free` |
| `radiusward_log_start_bytes` | gauge | lowest log position still on this member's disk |
| `radiusward_log_purge_floor_bytes` | gauge | position below which nobody needs the log ([ADR 0014](../adr/0014-log-purge.md)) |

### Export (members with `export.sinks`)

| Metric | Type | Meaning |
|---|---|---|
| `radiusward_export_exporting{sink}` | gauge | 1 on the member holding the sink's lease |
| `radiusward_export_lag_bytes{sink}` | gauge | log not yet written by the sink, up to its last entry with rows: accounting, and the idle sweeps that closed sessions (since 2026-12-09; before, only accounting, so after a mass expiry without traffic it read 0 while closures were still being written). `admin sinks` shows the same lag |
| `radiusward_export_lag_seconds{sink}` | gauge | age of the newest exported entry while behind (exporting member) |
| `radiusward_export_detached{sink}` | gauge | 1 when an optional sink has been detached |
| `radiusward_export_epoch{sink}` | gauge | lease epoch; increases with every handover |
| `radiusward_export_rows_total{sink}`, `radiusward_export_batches_total{sink}` | counter | written by this member |
| `radiusward_export_last_batch_seconds{sink}` | gauge | duration of the last batch write |
| `radiusward_export_errors_total{sink}` | counter | failed writes and other sink errors (details: `lastError` on `/state`) |

### RADIUS server

| Metric | Type | Meaning |
|---|---|---|
| `radiusward_server_access_requests_total{result}` | counter | Access-Requests: `received`, `status_server`, `accepted`, `rejected`, `challenged`, `dropped`, `cache_hits`, `retransmit_in_flight`, `busy`, `message_authenticator_missing`, `device_refused`, `message_authenticator_failed`, `handler_errors`, `unknown_nas`, … (with `server.auth.enabled`) |
| `radiusward_server_access_in_flight` / `radiusward_server_access_reply_cache_entries` | gauge | Access-Requests with the workers; replies kept for retransmissions |
| `radiusward_server_virtual_server_requests_total{virtual_server,socket}` | counter | RADIUS packets per [virtual server](../configuration.md#virtual-servers-server) and socket (`accounting`, `auth`), before they are checked; `default` is today's ports |
| `radiusward_server_rotation_requests_total{nas,secret}` | counter | requests of NAS entries that accept a previous secret, by the secret they came with (`previous`, `current`); only while such an entry is configured ([rotating a shared secret](../configuration.md#rotating-a-shared-secret)) |
| `radiusward_server_virtual_server_connection_slots{virtual_server,pool}` | gauge | slots of each virtual server's own [connection pools](../configuration.md#virtual-servers-server), `default`'s too: `radsec` (RadSec and plain TCP), `dtls`, `tacacs`; only for the pools it has |
| `radiusward_server_virtual_server_connections{virtual_server,pool}` | gauge | connections and DTLS associations open in each of those pools; near its slots, the virtual server's next connection is refused |
| `radiusward_server_virtual_server_connections_refused_total{virtual_server,pool}` | counter | connections closed right after accepting and DTLS ClientHellos dropped because their virtual server's pool was full; a flood on one virtual server's port shows up here, under its name only |
| `radiusward_server_virtual_server_access_results_total{virtual_server,result}` | counter | Access-Requests decided per virtual server: `accepted`, `rejected`, `challenged` (with `server.auth.enabled`); one tenant's rejects rising shows here, not only in the total |
| `radiusward_server_virtual_server_unknown_nas_total{virtual_server}` | counter | packets from addresses that are no NAS entry of the virtual server whose port they reached: a NAS pointed at the wrong port shows up here |
| `radiusward_server_access_rejects_total{cause}` | counter | Access-Rejects by the cause the handler recorded (`wrong password`, `user not in any store`, `outside Login-Time`, `Simultaneous-Use not granted`, `client certificate revoked`, `server certificate refused by the device`, `EAP method failed`, …; `credentials or method rejected` when none was recorded); a fixed set of causes |
| `radiusward_server_eap_total{method,outcome}` | counter | EAP conversations by the outer method (`tls`, `peap`, `ttls`, `teap`, `pwd`, `sim`, `aka`, `aka-prime`, `md5`) and how the method ended: `succeeded` (authorization follows), `failed`, `too_many_rounds`, `store_unavailable`, `abandoned` (the device stopped answering before the method ended: often a device that does not trust the server's certificate) |
| `radiusward_server_store_lookups_total{store,result}` | counter | identity store look-ups that reached the store (cache hits excluded): `found`, `not_found`, `unavailable`; a virtual server's own stores carry a `virtual_server` label too, `default`'s none |
| `radiusward_server_store_lookup_seconds{store}` | histogram | how long those look-ups took (0.5 ms to 2.5 s buckets); with `virtual_server` for its own stores |
| `radiusward_server_sim_sqn_requests_total{outcome}` | counter | SIM sequence numbers asked of the cluster for EAP-AKA/AKA′: `ok`, `unsupported` (state version 8 not active), `capacity` (`service.sim.subscribers.max` reached), `unavailable` (no answer in time) |
| `radiusward_tls_certificate_expiry_timestamp_seconds{use}` | gauge | when the server certificate in use expires (Unix time): `eap`, `eap:<virtual server>` (one with EAP settings of its own), `radsec` (RadSec and DTLS), `radsec:<virtual server>` and `tacacs:<virtual server>` (one with a certificate of its own), `tacacs`; follows reloads |
| `radiusward_server_eap_tls_reloads_total{result}` / `radiusward_server_radsec_tls_reloads_total{use,result}` | counter | changes of the EAP or RadSec certificate, key, CA or CRL files: `loaded`, or `failed` (the previous ones kept); RadSec's by `use`, `radsec` (`default`'s) or `radsec:<virtual server>` (one with its own; the label is new since virtual server certificates: a query on the exact old labels needs it) |
| `radiusward_server_config_reloads_total{result}` | counter | reloads of the configuration (SIGHUP, `POST /reload`, the [configuration database](../configuration.md#virtual-servers-from-the-configuration-database-server)'s changes): `loaded`, or `failed` (the running one kept; the log says why) |
| `radiusward_server_rules_reloads_total{result}` / `radiusward_server_tacacs_rules_reloads_total{result}` | counter | changes of the authorization rules file (`auth.rules`) or the TACACS+ rules file (`tacacs.rules`) seen by its check: `loaded`, or `failed` (the previous rules kept); only with such a file |
| `radiusward_server_eap_tls_resumptions_total` | counter | EAP TLS handshakes that resumed an earlier session (PEAP and TTLS skip their inner method) |
| `radiusward_server_radsec_total{result}` / `radiusward_server_dtls_total{result}` / `radiusward_server_tcp_total{result}` | counter | RadSec, DTLS and plain TCP connections and packets: `connections_accepted`, `connections_refused`, `handshakes_failed`, `handshakes_resumed`, `nas_refused`, `requests`, `malformed`, `replies`, `dropped`, `timed_out`, `coa_sent`, `coa_answers`, `handshake_pool_full` (a handshake dropped: every handshake thread busy, `radsec.handshake.threads`), `restarted` (DTLS: a new handshake from the address of an established association finished and took its place; until then the association stays), `paused` (counted once per pause: a RadSec or TCP connection stopped reading because the authentication workers or the accounting table were full; it resumes when they have room, nothing is dropped), `closed_by_reload` (a connection or association closed because a reload removed its NAS entry, moved it to another virtual server or changed how it is matched), … |
| `radiusward_server_radsec_connections` / `radiusward_server_dtls_associations` | gauge | open RadSec connections and DTLS associations |
| `radiusward_server_tacacs_total{transport,result}` | counter | TACACS+ connections and packets (ADR 0070), `transport` `tls` or `plain`: `connections_accepted`, `connections_refused`, `device_limit`, `handshakes_failed`, `handshakes_resumed`, `handshake_pool_full`, `nas_refused`, `single_connect`, the requests by service (`authentication`, `authorization`, `accounting`), `malformed` (over plain TACACS+ often a wrong key), `too_long`, `obfuscation_mismatch`, `bad_sequence`, `bad_version` (a login with the wrong header minor version for its type, RFC 8907 §5.4.2; the log names the device), the logins `logins` (handed to the workers), `passed`, `failed`, `prompts` (GETUSER, GETPASS), `aborted`, `not_supported`, `sessions_refused`, `auth_busy`, `auth_timeouts`, `session_timeouts`, `closed_by_reload` (a connection closed because a reload removed its device, moved it to another virtual server or changed it), the authorizations `authorized`, `denied`, `authorization_errors`, the accounting records `accounted`, `accounting_duplicates`, `accounting_unsupported` (state version 10 not active yet), `accounting_export_lag` (a required sink over its lag), `record_too_long`, then `replies`, `timed_out`, `connections_closed`. Logins also count as Access-Requests in `radiusward_server_access_requests_total` |
| `radiusward_server_tacacs_connections` / `radiusward_server_tacacs_tls_reloads_total{use,result}` | gauge / counter | open TACACS+ connections; changes of the TACACS+ certificate, key, CA or CRL files, by `use`: `tacacs` or `tacacs:<virtual server>` |
| `radiusward_server_tacacs_replies_stale_total` | counter | answers from the workers for a TACACS+ session that had gone: answered with ERROR by `tacacs.auth.timeout` already, or its connection closed |
| `radiusward_server_nas_dynamic_total{result}` / `radiusward_server_nas_dynamic_entries` | counter / gauge | NAS entries looked up on demand (`nas.dynamic.*`): `lookups`, `found`, `not_found`, `failed`, `queue_full`, `expired`; entries loaded |
| `radiusward_server_proxy_requests_total{home,result}` | counter | Access-Requests proxied to a home server (ADR 0037): `requests`, `accepted`, `rejected`, `challenged`, `resent`, `timeouts`, `invalid` |
| `radiusward_server_proxy_home_alive{home}` | gauge | 1 while a home server answers, 0 while it is marked dead |
| `radiusward_server_inner_proxy_total{result}` | counter | inner-tunnel credentials checked by the home servers of their realms: `requests`, `accepted`, `rejected`, `no_answer` |
| `radiusward_server_coa_requests_total{result}` | counter | CoA and Disconnect-Requests to NAS (RFC 5176): `sent`, `resent`, `ack`, `nak`, `timeout`, `unreachable`, `invalid_responses` |
| `radiusward_server_coa_relay_total{result}` | counter | CoA and Disconnect-Requests from home servers, relayed: `received`, `unknown_sender`, `bad_authenticator`, `malformed`, `duplicate`, `ack`, `nak`, `no_session`, `no_answer`, `no_user` (no User-Name: refused), `not_its_user` (a user of a realm that home server does not serve, or a local one: refused) |
| `radiusward_server_simultaneous_use_disconnects_total{result}` | counter | oldest sessions disconnected for a new one (`coa.simultaneous.use = disconnect-oldest`): `acknowledged`, `failed` |
| `radiusward_server_store_sweep_total{result}` | counter | store sweeps (ADR 0036): `sweeps`, `users` looked up again, `disconnected`, `changed`, `unavailable`, `failed` (a sweep ended early: the cluster did not answer, or it failed; the next one runs at the interval) |
| `radiusward_server_auth_log_entries_total{result}` | counter | authentication log entries (ADR 0058): `written`, `dropped` (queue full), `failed` |
| `radiusward_server_trace_rows_total{result}` | counter | request traces kept in the database beside the authentication log (ADR 0052): `written`, `dropped` (their queue full or the database failing); only with `auth.log.sql.url` |
| `radiusward_backup_state{state}` | gauge | the cluster backup's state, 1 for the current one (`backing_up` once it records the live log; ADR 0065) |
| `radiusward_backup_live_log_position_bytes` | gauge | position of the cluster's log the backup has recorded; its distance to the members' `radiusward_cluster_log_position_bytes` is what a restore would lose |
| `radiusward_backup_restarts_total` | counter | times the backup started again from the latest snapshot because the members had purged their log past it ([backup.md](backup.md#is-the-backup-good)) |
| `radiusward_backup_snapshot_log_position_bytes` / `radiusward_backup_snapshot_timestamp_seconds` | gauge | log position and time (Unix) of the latest snapshot in the backup |
| `radiusward_server_verifier_events_total{verifier,event}` | counter | credential verifiers (ADR 0025): `accepted`, `rejected`, `unavailable`; Netlogon also `channels_opened`, `connections_opened`, `server_failures` and `channels_taken` (another client uses the same computer account: give each RADIUS server its own) — rising `unavailable` means the directory or domain controllers cannot be reached |
| `radiusward_server_access_reply_items_filtered_total{nas}` | counter | vendor attributes left out of Access-Accepts because the NAS entry is of another vendor (`nas.<name>.reply.vendors`) — expected for mixed-vendor groups; a NAS missing an attribute shows here |
| `radiusward_server_packets_total{result}` | counter | `received`, `committed`, `cache_hits`, `duplicates`, `stale`, `rejected`, `pending_full`, `ring_full`, `resubmitted`, `resubmitted_on_new_leader`, `malformed`, `unknown_nas`, `authenticator_failed`, `identity_missing`, `identity_fallback`, `device_refused` (a blocked device, or one not registered where unknown devices are refused, ADR 0077), `status_server`, `status_server_ignored` (Status-Server on the accounting port, ADR 0024), `cluster_unanswered` (the cluster session dropped and connected again: commands waited `server.cluster.answer.timeout` without a word from the cluster), … (all RADIUS server counters) |
| `radiusward_server_pending_requests` | gauge | requests waiting for a commit |
| `radiusward_server_response_cache_entries` | gauge | RFC 5080 response cache size: the answers kept, at most `server.response.cache.entries`, and the pending requests |
| `radiusward_server_cluster_connected` | gauge | 1 while connected to the cluster |

### Every process

`radiusward_jvm_memory_used_bytes{area}`, `radiusward_jvm_memory_committed_bytes{area}`,
`radiusward_jvm_memory_max_bytes`, `radiusward_jvm_gc_collections_total{gc}`,
`radiusward_jvm_gc_pause_seconds_total{gc}`, `radiusward_jvm_buffer_used_bytes{pool}` (direct memory), `radiusward_jvm_threads`, `radiusward_process_uptime_seconds`, `radiusward_process_cpu_seconds_total` (its rate is the
cores in use), `radiusward_process_cpus`,
`radiusward_log_messages_dropped_total` (logging ring full; the caller never blocks).

## Tracing one user or NAS

To see why a request is rejected, trace it ([ADR 0052](../adr/0052-request-traces.md)). With `trace.api.token` set
on the server:

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:9190/trace?user=alice&for=10m"
curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9190/trace          # conditions in force
curl -X DELETE -H "Authorization: Bearer $TOKEN" http://127.0.0.1:9190/trace
```

Each matching Access-Request then appears once in the log (logger `io.radiusward.trace`):

```
trace: Access-Request id 17 from NAS edge-1 -> Access-Reject in 412 µs
  request: User-Name = alice, User-Password = <16 bytes>, NAS-IP-Address = 10.0.0.1, ...
  user found in store main
  group applies: staff
  outside Login-Time Wk0800-1700
```

`nas=<entry>` and `station=<Calling-Station-Id>` work the same; `trace.users`, `trace.nas` and `trace.stations` set
conditions that last. Passwords, keys and EAP payloads are shown only as their length.

Every decision, not only traced ones, can also be kept: `auth.log.dir` and/or `auth.log.sql.url`
([ADR 0058](../adr/0058-authentication-log.md)) write each accept and reject with its cause.

## Alerts

[deploy/monitoring/alerts.yml](../../deploy/monitoring/alerts.yml), checked with `promtool` in
`MonitoringConfigIT`:

| Alert | When | Severity |
|---|---|---|
| `RadiuswardNoLeader` | no member is leader for 30 s | critical |
| `RadiuswardFrequentElections` | more than 3 elections in 15 min | warning |
| `RadiuswardMemberDown` | a member's `/metrics` unreachable for 1 min | warning |
| `RadiuswardExportLagWarning` | a sink more than 2 h behind (half the default `maxLag`) | warning |
| `RadiuswardExportBlocking` | accounting rejected because a required sink is over `maxLag` | critical |
| `RadiuswardSinkDetached` | an optional sink was detached | warning |
| `RadiuswardSinkErrors` | more than 5 sink errors in 10 min | warning |
| `RadiuswardDiskLow` | free space below `cluster.disk.min.free` | critical |
| `RadiuswardServerDropping` | a RADIUS server drops requests (pending table or ring full) for 5 min | warning |
| `RadiuswardServerDisconnected` | a RADIUS server not connected to the cluster for 1 min | critical |
| `RadiuswardRejectRatioHigh` | more than half of a RADIUS server's Access-Requests rejected for 10 min | warning |
| `RadiuswardIdentityStoreUnavailable` | an identity store does not answer a RADIUS server for 5 min | critical |
| `RadiuswardAuthWorkersSaturated` | Access-Requests dropped for lack of a free worker slot for 5 min | warning |
| `RadiuswardHomeServerDown` | a home server marked dead for 2 min | warning |
| `RadiuswardCertificateExpiring` | a RADIUS server's server certificate expires within 14 days | warning |
| `RadiuswardSimSequenceNumbersUnavailable` | EAP-AKA gets no sequence numbers from the cluster for 5 min | critical |
| `RadiuswardTacacsAccountingRefused` | TACACS+ accounting records answered with ERROR and not kept for 5 min: state version 10 not active, a required sink over its lag, or commands over 8 KiB | critical |
| `RadiuswardTacacsTimeouts` | TACACS+ logins, authorizations or accounting records not answered within `tacacs.auth.timeout` for 5 min | warning |
| `RadiuswardTacacsBrokenPackets` | a TACACS+ device's packets cannot be used for 10 min: a wrong key, obfuscation over the wrong transport, or the wrong minor version | warning |
| `RadiuswardTacacsConnectionsRefused` | TACACS+ connections refused for 5 min: `tacacs.connections`, the per-device limit or the handshake threads | warning |
| `RadiuswardConnectionPoolNearlyFull` | a virtual server's RadSec and TCP, DTLS or TACACS+ pool over 90 % used for 10 min: its next connections will be refused, the other virtual servers' are not affected; raise its pool (a reload; `default`'s a restart) or find what holds the slots | warning |
| `RadiuswardConnectionPoolRefusing` | connections of a virtual server refused for 5 min because its pool is full | warning |
| `RadiuswardReloadRefused` | a changed configuration, authorization rules file or TACACS+ rules file refused in the last 10 min: the running one stays, the change is not in use | warning |
| `RadiuswardBackupNotBackingUp` | the [backup](backup.md) has not recorded the live log for 15 min | warning |
| `RadiuswardBackupBehind` | the backup more than 64 MiB of log behind the members for 10 min | warning |
| `RadiuswardBackupSnapshotOld` | the backup's newest snapshot older than 3 h | warning |

Adjust the export thresholds when you change `maxLag`, and route the alerts with your Alertmanager.

When `RadiuswardNoLeader` or `RadiuswardFrequentElections` fires, each member's log has the course of its elections:
a line `cluster node <id>: election <from> -> <to>, role <role>` for every change of its election state (`CANVASS`,
`NOMINATE`, `CANDIDATE_BALLOT`, `FOLLOWER_LOG_AWAIT`, … `CLOSED`) and its role, read every 20 ms. A member stuck in one
state, or members that never reach `CLOSED` together, show where the election stops.

The Helm chart ships copies of the dashboards and alert rules (`deploy/helm/radiusward/files/`): after editing
`deploy/monitoring`, run `scripts/sync-chart-monitoring.sh` (`MonitoringConfigTest` fails while they differ).

# Kubernetes

The Helm chart in [`deploy/helm/radiusward`](../../deploy/helm/radiusward) runs three cluster members and the
RADIUS servers. Its design and the measurements behind it: [ADR 0062](../adr/0062-members-and-gateways-on-kubernetes.md),
[Phase 4 plan](../plans/phase-4.md).

## Install

```bash
helm install radiusward oci://ghcr.io/radiusward/charts/radiusward --version 0.5.0 \
     -n radius --create-namespace -f my-values.yaml          # a released chart (docs/operations/release.md)
helm install radiusward deploy/helm/radiusward -n radius --create-namespace -f my-values.yaml   # from a checkout
kubectl -n radius get pods -l app.kubernetes.io/instance=radiusward
kubectl -n radius exec radiusward-node-0 -- radiusward probe http://127.0.0.1:9090/ready
```

Every release tag publishes the chart (first: `0.1.0-rc.1`); a checkout installs the state of `main`.

A minimal `my-values.yaml`:

```yaml
profile: small                      # small | standard | large (ADR 0004)
node:
  persistence: {size: 100Gi, storageClass: local-ssd}
  export:
    postgres: {enabled: true, url: "jdbc:postgresql://postgres:5432/radius", existingSecret: radius-db}
server:
  nas:
    - {name: branch-routers, address: 10.20.0.0/16, existingSecret: nas-secrets, existingSecretKey: branch, vendor: cisco}
  auth:
    enabled: true
    stores:
      - {name: db, type: sql, url: "jdbc:postgresql://postgres:5432/radius", user: radius, existingSecret: radius-db}
    eap:
      methods: [peap, ttls]
      tls: {existingSecret: radius-eap-tls}     # kubernetes.io/tls Secret, plus ca.crt for EAP-TLS
```

## What the chart creates

| Object | Purpose |
|---|---|
| StatefulSet `<release>-node` (3 pods) | the members; `cluster.node.id` is the pod index, members find each other by DNS name; one volume each |
| Service `<release>-node` (headless) | the members' DNS names, published before they are ready (none is ready without a quorum) |
| StatefulSet `<release>-server` (default 2) | the RADIUS servers; `server.id` is the pod index, `server.egress.host` the pod IP; no volumes |
| Service `<release>-server-<n>` per RADIUS server | its address for the NAS devices (LoadBalancer, `externalTrafficPolicy: Local`) |
| Service `<release>-servers` (optional) | one address for all RADIUS servers, `sessionAffinity: ClientIP` |
| PodDisruptionBudgets | members `maxUnavailable: 1`, RADIUS servers `minAvailable: 1` |
| ConfigMaps, Secret | `cluster.properties` and `server.properties`; passwords and users files given in values |
| NetworkPolicies (optional) | Aeron only between members and RADIUS servers; RADIUS from `networkPolicy.radiusClientCIDRs` |
| PodMonitor, PrometheusRule, dashboard ConfigMaps (optional) | the alerts and Grafana dashboards of [monitoring.md](monitoring.md) |

Every key of [configuration.md](../configuration.md) is reachable through `node.config` and `server.config` (added
to the properties files last, so they win). Secrets never go into the ConfigMaps: NAS secrets and store passwords
are passed as environment variables from Secrets and referenced as `${env:...}`; users files and certificates are
mounted from Secrets. A change of the RADIUS servers' configuration or Secret restarts them one at a time; a change of the
members' configuration rolls the members.

Every value the chart reads is below. `values.schema.json` describes them all: `helm install`, `upgrade`, `template`
and `lint` refuse a key the chart does not know (a misspelled one would otherwise be ignored without a word) and a
value of the wrong type or outside its range. Top-level keys of your own (`global`, a parent chart's) are left alone.

**General**

| Value | Default | Meaning |
|---|---|---|
| `image.repository`, `.tag`, `.pullPolicy` | `ghcr.io/radiusward/radiusward-server`, the chart's `appVersion`, `IfNotPresent` | the image of members, RADIUS servers and the backup |
| `imagePullSecrets` | `[]` | Secrets to pull the images with (`- name: …`) |
| `profile` | `small` | JVM sizes and resources: members 1 CPU / 1.5 Gi (`small`), 2 / 4 Gi, 4 / 11 Gi; RADIUS servers 1 / 768 Mi, 2 / 1.25 Gi, 4 / 2.25 Gi. Requests equal limits |
| `clusterDomain` | `cluster.local` | the cluster's DNS domain, in the members' addresses |
| `securityContext.runAsUser`, `.runAsGroup`, `.fsGroup` | `10001` | the user and group every pod runs as, and the group that owns the volumes |

**Cluster members** (`node.*`)

| Value | Default | Meaning |
|---|---|---|
| `node.replicas` | `3` | fixed: the cluster is three members (ADR 0062) |
| `node.basePort` | `9000` | `cluster.base.port`: the first of each member's ports, also what the RADIUS servers and the backup connect to |
| `node.leaderHeartbeatTimeout` | `1500ms` | measured on Kubernetes without NAS retransmissions (ADR 0062) |
| `node.electionTimeout` | `500ms` | how long an election waits for votes |
| `node.seedTimeout` | `20s` | a member starting on an empty volume is first seeded from the others ([below](#replacing-a-members-volume)); `0s`: off |
| `node.terminationGracePeriodSeconds` | `60` | time a member has to stop |
| `node.persistence.size`, `.storageClass`, `.accessModes` | `100Gi`, the cluster's default, `[ReadWriteOnce]` | one volume per member; use a class that honours fsync |
| `node.resources` | the profile's | overrides the profile's requests and limits |
| `node.shmSize` | the profile's | overrides the profile's `/dev/shm` size (an in-memory emptyDir, charged to the pod's memory) |
| `node.antiAffinity`, `server.antiAffinity` | `hard` | one member (server) per node; `soft` or `none` for small test clusters |
| `node.zoneSpread` | `false` | also spread members over zones |
| `node.nodeSelector`, `.tolerations`, `.podAnnotations` | none | placement and annotations of the members' pods |
| `node.config` | `{}` | more properties for the members, e.g. `snapshot.interval: 1h` |
| `node.extraEnv` | `[]` | more environment variables for the members' containers |

**Export** (`node.export.*`)

| Value | Default | Meaning |
|---|---|---|
| `node.export.postgres.enabled`, `.url`, `.user` | off, —, `radiusward` | the PostgreSQL sink ([export.md](export.md)) and where it writes |
| `node.export.postgres.password`, `.existingSecret`, `.existingSecretKey` | —, —, `password` | its password: given here (the chart makes a Secret), or read from a Secret of your own |
| `node.export.postgres.mode` | `sessions` | `sessions` or `sessions+events` |
| `node.export.postgres.radacctView` | `false` | also the read-only `radacct` view over the sessions |
| `node.export.kafka.enabled`, `.bootstrapServers`, `.mode`, `.createTopics` | off, —, `sessions`, `false` | the Kafka sink, a plug-in copied in by an init container ([below](#kafka-export)) |
| `node.export.kafka.jaasExistingSecret`, `.jaasExistingSecretKey` | —, `jaas` | a Secret with the SASL JAAS line |
| `node.export.kafka.config` | `{}` | more `sink.kafka.*` keys |
| `node.export.kafka.image.repository`, `.tag` | `ghcr.io/radiusward/radiusward-sink-kafka`, the chart's `appVersion` | the plug-in's image |

**Backup** (`backup.*`, [below](#backup-and-a-lost-quorum))

| Value | Default | Meaning |
|---|---|---|
| `backup.enabled` | `true` | a continuous backup outside the cluster (ADR 0065) |
| `backup.port` | `9900` | the first of its four ports |
| `backup.source` | `follower` | which member it copies from: `follower` (spares the leader), `leader` or `any` |
| `backup.interval` | `30m` | how often it fetches a newer snapshot |
| `backup.persistence.size`, `.storageClass`, `.accessModes` | `100Gi`, the cluster's default, `[ReadWriteOnce]` | its volume; in another failure domain than the members' where you can |
| `backup.resources` | 250m CPU, 768Mi | its requests and limits |
| `backup.nodeSelector`, `.tolerations` | none | its placement |

**RADIUS servers** (`server.*`)

| Value | Default | Meaning |
|---|---|---|
| `server.replicas` | `2` | how many RADIUS servers, each with a Service of its own |
| `server.terminationGracePeriodSeconds` | `30` | time a RADIUS server has to stop |
| `server.minReadySeconds` | `10` | a restarted RADIUS server serves this long before the next one restarts |
| `server.shutdownDrain` | `5s` | after SIGTERM: not ready but still answering for this long, so the Service stops sending first |
| `server.resources`, `.shmSize` | the profile's | override the profile's |
| `server.nodeSelector`, `.tolerations`, `.podAnnotations` | none | placement and annotations of the RADIUS servers' pods |
| `server.ports.auth`, `.acct` | `1812`, `1813` | `default`'s authentication and accounting ports |
| `server.service.type`, `.externalTrafficPolicy` | `LoadBalancer`, `Local` | the per-server Services; `Local` keeps the NAS source address, which NAS entries are matched by |
| `server.service.annotations`, `.loadBalancerSourceRanges` | none | for every per-server Service: annotations, and the source ranges the load balancer admits |
| `server.service.perServer` | `{}` | by pod index (`"0"`, `"1"`, …): a fixed `loadBalancerIP` and `annotations` of its own |
| `server.sharedService.enabled`, `.type`, `.externalTrafficPolicy`, `.annotations` | off, `LoadBalancer`, `Local`, none | one Service for all RADIUS servers, for small setups: a failed node's NAS wait until Kubernetes notices ([below](#nas-configuration-two-radius-servers)) |
| `server.nas[]` | — | `name`, `address` (address or CIDR), `secret` or `existingSecret`/`existingSecretKey`, `vendor`, `id`, `virtualServer`; for TACACS+ `tacacs`, `tacacsIdentity`, `tacacsKey` or `tacacsKeyExistingSecret`/`tacacsKeyExistingSecretKey` |
| `server.virtualServers[]` | — | [virtual servers](../configuration.md#virtual-servers-server): `name`, `host`, `ports` (`acct`, `auth` with `server.auth.enabled` — both left out for a virtual server with no UDP, which then needs another of them —, optional `radsec`, `dtls`, `tcpAuth` and `tcpAcct`, `tacacsTls`, `tacacsPlain`), `tls` (certificates of its own: `radsecExistingSecret` for its RadSec and DTLS listeners, `tacacsExistingSecret` for TACACS+ over TLS, each a Secret with `tls.crt`, `tls.key` and `ca.crt`, mounted under `/etc/radiusward/tls/vs/<name>/`; refused without a listener that presents it; a renewed Secret is picked up without a restart, as `default`'s) and `config` (more `virtual-server.<name>.*` keys). Their ports join the Services (named `vs<n>-acct`, `vs<n>-auth`, …), the pods and the network policy; NAS entries join one with `server.nas[].virtualServer`. The chart writes `server.exposed.ports` from the same list, so a port missing from the Service, added through `server.config`, shows up as `notExposed` |
| `server.auth.enabled` | `false` | authentication; needs at least one store |
| `server.auth.stores[]` | — | `file` (`users` or a Secret with the users file), `sql` (`url`, `user`, `password` or `existingSecret`/`existingSecretKey`); `chap`, `mschap` |
| `server.auth.eap.methods`, `.tls.existingSecret` | — | EAP methods and the server certificate Secret (`tls.crt`, `tls.key`, `ca.crt`) |
| `server.coa.enabled`, `.port` | off, `3799` | CoA and Disconnect (UDP) |
| `server.radsec.enabled`, `.port`, `.existingSecret` | off, `2083`, — | RadSec with that certificate Secret (`tls.crt`, `tls.key`, `ca.crt`) |
| `server.tacacs.enabled`, `.tls.existingSecret`, `.rules` | off | TACACS+ ([tacacs.md](../tacacs.md)): the Services publish 300/tcp (TLS, with that certificate Secret) and 49/tcp (plain, when a NAS entry has a key) to the container's 3300 and 4949, so no capability is needed; the rules in a ConfigMap of their own, reloaded without a restart. NAS entries add `tacacs`, `tacacsIdentity`, `tacacsKey` or `tacacsKeyExistingSecret` |
| `server.tacacs.tls.port`, `.tls.containerPort`, `.plain.port`, `.plain.containerPort` | `300`, `3300`, `49`, `4949` | the ports the Services publish and the unprivileged ones the container listens on |
| `server.tacacs.existingRulesConfigMap` | — | a ConfigMap of your own with the key `tacacs.rules`, instead of `rules` |
| `server.config` | `{}` | more properties for the RADIUS servers |
| `server.extraEnv` | `[]` | more environment variables for their containers |

**Network policy and monitoring**

| Value | Default | Meaning |
|---|---|---|
| `networkPolicy.enabled` | `false` | NetworkPolicies for members, RADIUS servers and the backup |
| `networkPolicy.monitoringNamespaceSelector` | the namespace `monitoring` | which namespaces may reach the management port (metrics, `/ready`, the APIs) |
| `networkPolicy.radiusClientCIDRs` | `[]` (anywhere) | the networks RADIUS clients may come from |
| `metrics.podAnnotations` | `true` | `prometheus.io/scrape`, `/port`, `/path` on the pods |
| `metrics.serviceMonitor.enabled`, `.interval`, `.labels` | off, `15s`, none | a PodMonitor for members and RADIUS servers (Prometheus Operator) |
| `metrics.prometheusRule.enabled`, `.labels` | off, none | the alerts of `deploy/monitoring/alerts.yml` as a PrometheusRule |
| `metrics.dashboards.enabled`, `.labels`, `.annotations` | off, `grafana_dashboard: "1"`, none | the dashboards as ConfigMaps for the Grafana sidecar |

## Kafka export

The Kafka sink ([docs/sinks/kafka.md](../sinks/kafka.md)) is a plug-in, not part of the image. With
`node.export.kafka.enabled`, every member pod gets an init container from `node.export.kafka.image`
(`ghcr.io/radiusward/radiusward-sink-kafka`, the chart's app version by default): the plug-in's jars on top of the
radiusward image, so the node pulls only their layer. It copies them into an `emptyDir` that the member mounts
read-only as its plug-in directory, and exits before the member starts; it costs no memory while the member runs.

```yaml
node:
  export:
    kafka:
      enabled: true
      bootstrapServers: kafka-0.kafka:9092,kafka-1.kafka:9092,kafka-2.kafka:9092
      mode: sessions+events
      createTopics: true                 # or create the topics beforehand (docs/sinks/kafka.md)
      jaasExistingSecret: kafka-jaas     # key `jaas`: the SASL JAAS line
      config:
        kafka.security.protocol: SASL_SSL
        kafka.sasl.mechanism: SCRAM-SHA-512
```

It runs next to the PostgreSQL sink when both are enabled (`export.sinks=pg,kafka`). `config` takes any further
`sink.kafka.*` key, such as `topic.sessions` or `kafka.compression.type`.

## NAS configuration: two RADIUS servers

Configure every NAS with two radiusward RADIUS servers as its primary and secondary server (authentication and accounting).
When a node fails, the NAS retries through the other RADIUS server and the cluster recognises the retry as the same
request. With a single shared address, Kubernetes keeps sending part of the traffic to the failed node's RADIUS server
until it marks the node NotReady (about 40–50 s); in the spike that lost 7.6 % of the accounting, two addresses lost
nothing.

NAS entries are matched by the packets' source address, so the RADIUS servers must see it: `externalTrafficPolicy: Local`
(the chart's default) on cloud load balancers and MetalLB, or RADIUS servers on edge nodes with host networking. CoA,
Disconnect and proxied requests leave with the node's address; NAS devices and home servers must accept those.

## Nodes

- **UDP buffers.** Aeron wants larger socket buffers than most kernels allow; these sysctls are not namespaced, so
  set them on the nodes (or with a privileged DaemonSet you choose to run):

  ```bash
  sysctl -w net.core.rmem_max=2097152 net.core.wmem_max=2097152
  ```

- **Storage.** Every Accounting-Response waits for an fsync on a majority of members: use a storage class whose
  volumes honour fsync and answer quickly — local volumes (local-path, TopoLVM, OpenEBS LocalPV) are best; network
  block storage works with higher latency. Size: the log between snapshots and purges plus two snapshots
  (100 Gi is ample for 500k sessions).
- **CPU.** Members get guaranteed CPU (requests = limits): a throttled or paused leader looks dead and costs an
  election.

## Replacing a member's volume

Delete the member's claim and pod (`kubectl delete pvc data-<release>-node-1 --wait=false; kubectl delete pod
<release>-node-1`). The new pod finds its volume empty and first copies the latest snapshot and the log after it from
the other members (`node.seedTimeout`, 20 s; [ADR 0063](../adr/0063-seeding-a-replaced-member.md)); on kind this took
4 s under load and the member was ready 10 s after it started. While it is away the other two keep the quorum. The
first install waits `node.seedTimeout` once, as there is nobody to copy from yet.

## Backup and a lost quorum

The chart runs a continuous backup outside the cluster (`backup.enabled`, its own 100 Gi volume,
[ADR 0065](../adr/0065-cluster-backup.md)). After a lost quorum `scripts/k8s-restore.sh -n <namespace> -r <release>`
restores all three members from it; see [backup.md](backup.md).

## Upgrades

`helm upgrade` rolls the members one at a time: a restarted member counts as ready only once its election is
closed, so the next one waits until it has caught up, and the cluster keeps its quorum. Each member restart may
cost one leader election (~2 s with the default timeouts, within a NAS's retransmission time). On kind, rolling all
members under accounting and authentication load lost nothing and caused no retransmission. Rolling the RADIUS servers
lost nothing either, but each RADIUS server's own Service has no other pod behind it: requests a NAS sends to a RADIUS server
while it restarts (a few seconds) are answered only after the NAS's timeout, through its secondary RADIUS server (on kind
about 200 of 5500 requests, max 3 s). `server.shutdownDrain` (5 s) keeps a stopping RADIUS server answering after it
reports not ready, which helps the shared Service and load balancers with health checks; restart RADIUS servers in quiet
hours if NAS timeouts matter.

State-machine changes activate on their own once every member runs the new version
([ADR 0005](../adr/0005-log-determinism-versioning.md)); after that, going back to an image older than the active
state version is refused.

## Tests

`scripts/k8s-tests.sh` builds the image, creates a kind cluster with three workers, installs the chart and runs
accounting and Access-Request load from a pod through both RADIUS servers while it kills the leader, rolls the members,
rolls the RADIUS servers, puts load through a [virtual server](../configuration.md#virtual-servers-server) of the
chart (its own ports, NAS entry and secret) while the RADIUS servers roll, replaces a member's volume after a purge and
restores the whole cluster from the backup after deleting every member's volume; a lost request fails the run. The RADIUS servers get LoadBalancer addresses from MetalLB
(L2, `externalTrafficPolicy: Local`), and a NAS outside the cluster — a container on kind's network, known to
radiusward only by its own /32 address — sends accounting and Access-Requests through them, so a load balancer
that rewrote the source address would fail the run. It runs nightly in CI (`k8s-tests.yml`, pod logs as an
artifact) and takes about 25 minutes; `KEEP=1` keeps the cluster, and scenario names (`baseline loadbalancer
leader-kill member-roll server-roll virtual-server replace-volume restore-quorum`) run a subset. `scripts/k8s-tests.sh scale` (opt-in, ~10 min)
puts 500k sessions and Access-Requests through both RADIUS servers while it kills the leader, cuts a member off with a
NetworkPolicy and drains a node to completion once every member is ready ([Phase 4 report](../plans/phase-4.md#phase-4-report)).

In every build, without a cluster: CI lints the chart and validates what it renders against the Kubernetes schemas
(defaults, and everything on), `MonitoringConfigTest` keeps the chart's copies of the alerts and dashboards equal to
`deploy/monitoring`, and `ChartValuesTest` fails when a value of `values.yaml` has no entry in `values.schema.json`
or is not named in this guide.

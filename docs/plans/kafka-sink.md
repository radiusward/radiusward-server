# Plan: the Kafka sink

Design: [ADR 0069](../adr/0069-kafka-sink.md). The sink's page: [sinks/kafka.md](../sinks/kafka.md). Roadmap: Phase 3b.

Status: done (2026-12-05): K1–K5.

Each package is its own branch and pull request, merged when every test passes.

| | What | Status |
|---|---|---|
| K1 | ADR 0069, the sink's page, this plan; the file sink's JSON records move to `export-api` as `ExportJson`, shared by both sinks | ✅ |
| K2 | `sinks/kafka`: the transactional writer, the checkpoint topic, fencing by `transactional.id` and by epoch; the sink guide's tests and the second-producer test against `apache/kafka` (Testcontainers) | ✅ |
| K3 | `transactions = false` (`IDEMPOTENT_REPLAY`), `create.topics`, `sink.<name>.kafka.*` passed to the Kafka clients (the sink's own settings refused); `docs/configuration.md`. Metrics: the exporter's per-sink metrics cover the sink, so none of its own | ✅ |
| K4a | the plug-in, outside the image: `radiusward-sink-kafka-<version>-plugin.zip` (the sink, `kafka-clients` and its libraries, `slf4j-api` and Log4j's slf4j bridge, the licences), attached to every release; `PluginZipIT` pins its contents; `KafkaPluginIT` (e2e) starts members from radiusward.jar with the unpacked zip as their plug-in directory. Found by it and fixed: a sink thread now runs with the sink's class loader as its context loader, which the Kafka client needs to find its own classes | ✅ |
| K4b | the image `ghcr.io/radiusward/radiusward-sink-kafka:<version>`: the zip's jars on the radiusward image of the same version (one ~20 MB layer to pull), built and pushed by the release with the same tags; `node.export.kafka.*` in the Helm chart (an init container copies the jars into an `emptyDir`, the member mounts it read-only; SASL from a Secret); `compose.kafka.yaml`, an override file rather than a profile, so the members' settings change only with it (single-node Kafka, the unpacked zip mounted). Tried locally: Compose with Kafka end to end (topics created, records read committed), the plug-in image's copy as user 10001 on a read-only root | ✅ |
| K4c | `radiusward admin verify-export --config <members' file> --sink <name>`: a sink read back through its plug-in (`SinkProvider.exportedSessions`, new in `export-api`), loaded as a member loads it, so `kafka-clients` stays out of radiusward.jar; the Kafka sink reads its sessions topic committed, newest version per session. Tests: the checks against any store, the command line, and against a real Kafka with a resync's replay | ✅ |
| K5 | `KafkaExportFailoverIT`, nightly: the member exporting to Kafka killed under load (stronger than the leader: it forces the lease handover and the fencing), every acknowledged session in Kafka and equal to the cluster; `Options.kafka` in the containers' cluster; roadmap and failure matrix. The README and the architecture diagram changed with K4 | ✅ |

## Decisions (2026-12-04)

- Both data topics are keyed by the session (NAS-wide events by `nas:<nas id>`), not by `event_id` as the roadmap
  first said: a session's records stay in order in one partition; events are deduplicated by the `event_id` field and
  header.
- The mode without transactions comes in K3, for services that do not offer them.
- ~~The image bundles the plug-in, like the PostgreSQL sink.~~ Changed 2026-12-05: the sink is a plug-in outside the
  image (a zip per release, a small image for Kubernetes), so deployments without Kafka carry none of it.
- Tests run against the official `apache/kafka` image (KRaft); Redpanda may follow as a second broker.

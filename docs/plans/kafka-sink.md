# Plan: the Kafka sink

Design: [ADR 0069](../adr/0069-kafka-sink.md). The sink's page: [sinks/kafka.md](../sinks/kafka.md). Roadmap: Phase 3b.

Status: K1–K3 done; K4 next.

Each package is its own branch and pull request, merged when every test passes.

| | What | Status |
|---|---|---|
| K1 | ADR 0069, the sink's page, this plan; the file sink's JSON records move to `export-api` as `ExportJson`, shared by both sinks | ✅ |
| K2 | `sinks/kafka`: the transactional writer, the checkpoint topic, fencing by `transactional.id` and by epoch; the sink guide's tests and the second-producer test against `apache/kafka` (Testcontainers) | ✅ |
| K3 | `transactions = false` (`IDEMPOTENT_REPLAY`), `create.topics`, `sink.<name>.kafka.*` passed to the Kafka clients (the sink's own settings refused); `docs/configuration.md`. Metrics: the exporter's per-sink metrics cover the sink, so none of its own | ✅ |
| K4 | the plug-in, outside the image: `radiusward-sink-kafka-<version>-plugin.zip` on every release (the sink, `kafka-clients` and its libraries, `slf4j-api` and Log4j's slf4j bridge) and the image `ghcr.io/radiusward/radiusward-sink-kafka:<version>` with the same jars; a test that loads the sink from the zip through the exporter's plug-in class loader; `plugins` in the Helm chart (copied into the plug-in directory before the member starts) and a `kafka` profile in Compose; `radiusward admin verify-export` for Kafka; the zip's licences | |
| K5 | a nightly fault-injection scenario (leader killed under load, every acknowledged record in Kafka); README, roadmap and the architecture diagram's Kafka box no longer "planned" | |

## Decisions (2026-12-04)

- Both data topics are keyed by the session (NAS-wide events by `nas:<nas id>`), not by `event_id` as the roadmap
  first said: a session's records stay in order in one partition; events are deduplicated by the `event_id` field and
  header.
- The mode without transactions comes in K3, for services that do not offer them.
- ~~The image bundles the plug-in, like the PostgreSQL sink.~~ Changed 2026-12-05: the sink is a plug-in outside the
  image (a zip per release, a small image for Kubernetes), so deployments without Kafka carry none of it.
- Tests run against the official `apache/kafka` image (KRaft); Redpanda may follow as a second broker.

# Third-party licenses

## Bundled content

| Component | Where | License | Notes |
|---|---|---|---|
| FreeRADIUS dictionaries | `radius-dictionary-freeradius` | [CC BY 4.0](radius-dictionary-freeradius/LICENSE-CC-BY-4.0.txt) | Copyright The FreeRADIUS Server project and contributors. Unmodified except the root `dictionary` (one `$INCLUDE` commented out, recorded in its header). Source commit: [`SOURCE.properties`](radius-dictionary-freeradius/src/main/resources/io/radiusward/radius/dictionary/freeradius/SOURCE.properties). Only files carrying the CC BY 4.0 header are bundled; `scripts/update-dictionaries.sh` enforces this. |

## Ported code

| Component | Where | License | Notes |
|---|---|---|---|
| yescrypt reference implementation (Openwall) | `server/.../Yescrypt.java` | BSD-2-Clause | Copyright 2009 Colin Percival, 2013-2018 Alexander Peslyak. Ported to Java; the notice is kept in the file. |

## Runtime dependencies

| Dependency | License |
|---|---|
| [Agrona](https://github.com/aeron-io/agrona) | Apache-2.0 |
| [Aeron](https://github.com/aeron-io/aeron) (client, driver, archive, cluster) | Apache-2.0 |
| [Apache Log4j 2](https://logging.apache.org/log4j/2.x/) (api, core) | Apache-2.0 |
| [LMAX Disruptor](https://github.com/LMAX-Exchange/disruptor) 4.x (used by Log4j2 async loggers) | Apache-2.0 |
| [PostgreSQL JDBC driver (pgjdbc)](https://jdbc.postgresql.org/) (PostgreSQL sink) | BSD-2-Clause |
| [Bouncy Castle](https://www.bouncycastle.org/) (bcprov, bcpkix; `radiusward-embedded` only, for its throwaway CA; not in the image) | MIT (Bouncy Castle Licence) |

## Kafka sink plug-in

`radiusward-sink-kafka-<version>-plugin.zip`, a separate download attached to each release and not part of the image
or `radiusward.jar` ([ADR 0069](docs/adr/0069-kafka-sink.md)), carries these jars unmodified, each with its own
licence and notice files inside:

| Dependency | License |
|---|---|
| [Apache Kafka client](https://kafka.apache.org/) (`kafka-clients`) | Apache-2.0 |
| [zstd-jni](https://github.com/luben/zstd-jni) (with the Zstandard native library) | BSD-2-Clause |
| [snappy-java](https://github.com/xerial/snappy-java) (with the Snappy native library) | Apache-2.0 (Snappy: BSD-3-Clause) |
| [lz4-java](https://github.com/yawkat/lz4-java) | Apache-2.0 |
| [SLF4J API](https://www.slf4j.org/) | MIT |
| [Apache Log4j 2 SLF4J 2 bridge](https://logging.apache.org/log4j/2.x/) (`log4j-slf4j2-impl`) | Apache-2.0 |

## Container image

The published image (`deploy/docker/Dockerfile`) is based on
[`eclipse-temurin:25-jre-noble`](https://hub.docker.com/_/eclipse-temurin): the Eclipse Temurin JRE
(GPL-2.0 with Classpath Exception) on Ubuntu 24.04 (packages under their own licenses, listed in the image's
SBOM). radiusward runs on it unmodified. The Kafka sink's plug-in image `ghcr.io/radiusward/radiusward-sink-kafka`
(`deploy/docker/kafka-plugin.Dockerfile`) is that image with the plug-in zip's jars added (above).

## Build and test dependencies (not distributed)

| Dependency | License | Use |
|---|---|---|
| JUnit 5 | EPL-2.0 | tests |
| AssertJ | Apache-2.0 | tests |
| jqwik | EPL-2.0 | property-based fuzz tests |
| aaa4j-radius | Apache-2.0 | reference implementation for differential tests |
| SBE (sbe-tool) | Apache-2.0 | code generation for the protocol module; generated code ships, the tool does not |
| JMH | GPL-2.0 with Classpath Exception | benchmarks module only (`-Pbench`), never shipped |
| Testcontainers (with docker-java, PostgreSQL and Kafka modules) | MIT (Apache-2.0) | `testing/linux-tests`, PostgreSQL and Kafka sink tests |
| `apache/kafka` container image | Apache-2.0 | the Kafka sink's tests, pulled by the test, not distributed |
| PostgreSQL, Prometheus, Grafana container images | PostgreSQL License, Apache-2.0, AGPL-3.0 | referenced by the compose file and tests, pulled by the user, not distributed |
| [LazyFS](https://github.com/dsrhaslab/lazyfs) | MIT | built from source into the test image `radiusward-test` (`testing/linux-tests/docker`, with a small `statfs` patch), never published |
| spdlog, toml11 | MIT | LazyFS build dependencies, test image only |
| Spotless, palantir-java-format, JaCoCo, Maven plugins | Apache-2.0 / EPL-2.0 | build tooling |

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.kafka;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import org.junit.jupiter.api.Test;

/**
 * The plug-in zip brings what radiusward.jar lacks and nothing it has (ADR 0069): every jar in export.plugins.dir goes
 * onto one class loader under the member's, whose own classes win, so a duplicate would only waste space and a missing
 * library would fail when the sink starts. A new dependency of kafka-clients shows up here first.
 */
class PluginZipIT {

    @Test
    void holdsTheSinkItsLibrariesAndTheLicencesOnly() throws IOException {
        Path zip;
        try (Stream<Path> files = Files.list(Path.of("target"))) {
            zip = files.filter(p -> p.getFileName().toString().endsWith("-plugin.zip"))
                    .findFirst()
                    .orElseThrow(() -> new AssertionError("no plug-in zip in target/: run the package phase"));
        }
        List<String> entries;
        try (ZipFile z = new ZipFile(zip.toFile())) {
            entries = z.stream()
                    .filter(e -> !e.isDirectory())
                    .map(ZipEntry::getName)
                    .toList();
        }
        List<String> jars = entries.stream()
                .filter(n -> n.endsWith(".jar"))
                .map(n -> n.replaceFirst("-\\d[^/]*\\.jar$", ""))
                .sorted()
                .toList();
        assertThat(jars)
                .containsExactly(
                        "kafka-clients",
                        "log4j-slf4j2-impl",
                        "lz4-java",
                        "radiusward-sink-kafka",
                        "slf4j-api",
                        "snappy-java",
                        "zstd-jni");
        assertThat(entries).filteredOn(n -> n.endsWith(".jar")).allMatch(n -> !n.contains("/"), "at the top level");
        assertThat(entries).contains("licenses/LICENSE", "licenses/NOTICE", "licenses/THIRD-PARTY-LICENSES.md");
    }
}

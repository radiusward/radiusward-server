/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.export.SqlMigrations;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/**
 * A released migration of the configuration database never changes: databases record each one's checksum and refuse to
 * start when a migration they applied differs. {@code released-config-migrations.txt} lists every migration a release
 * shipped with its checksum; a change to one fails here before it fails at a user's upgrade. New migrations are added
 * at the end, and to the file when they are released ({@code -Dmigrations.update=true} writes it anew, for review).
 */
class ReleasedConfigMigrationsTest {

    private static final Path RELEASED = Path.of("src/test/resources/released-config-migrations.txt");

    private static Map<String, String> current() {
        Map<String, String> m = new LinkedHashMap<>();
        for (SqlMigrations.Migration migration : ConfigJdbc.migrations()) {
            m.put(migration.name(), migration.checksum());
        }
        return m;
    }

    @Test
    void releasedMigrationsAreUnchangedAndNewOnesComeAfterThem() throws Exception {
        Map<String, String> current = current();
        if (Boolean.getBoolean("migrations.update")) {
            Files.writeString(
                    RELEASED,
                    "# Every migration of the configuration database a release shipped, in order, with its SHA-256: never change one of these.\n"
                            + current.entrySet().stream()
                                    .map(e -> e.getKey() + " " + e.getValue())
                                    .collect(Collectors.joining("\n"))
                            + "\n",
                    StandardCharsets.UTF_8);
        }
        List<String[]> released = Files.readAllLines(RELEASED, StandardCharsets.UTF_8).stream()
                .filter(l -> !l.isBlank() && !l.startsWith("#"))
                .map(l -> l.split(" ", 2))
                .toList();
        assertThat(released).as("migrations released").isNotEmpty();
        List<String> names = List.copyOf(current.keySet());
        for (int i = 0; i < released.size(); i++) {
            String name = released.get(i)[0];
            assertThat(names.get(i))
                    .as("released migration %d keeps its place", i + 1)
                    .isEqualTo(name);
            assertThat(current.get(name))
                    .as("%s was released: databases that applied it refuse a changed one", name)
                    .isEqualTo(released.get(i)[1]);
        }
    }
}

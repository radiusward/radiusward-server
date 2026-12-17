/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The Docker Hub images CI pulls from the GHCR mirror ({@code testing/test-images/mirror.txt}) include the ones the
 * tests use now: PostgreSQL's, and Testcontainers' own clean-up container (ryuk), whose version follows the library's.
 * A new image or version missing from the list still works in CI, from Docker Hub; this says to add it.
 */
class TestImageMirrorTest {

    private static List<String> mirrored() throws IOException {
        return Files.readAllLines(
                        ShippedConfig.root().resolve("testing/test-images/mirror.txt"), StandardCharsets.UTF_8)
                .stream()
                .map(String::trim)
                .filter(l -> !l.isEmpty() && !l.startsWith("#"))
                .toList();
    }

    @Test
    void theMirrorHasTheImagesTheTestsUse() throws IOException {
        assertThat(mirrored())
                .as("testing/test-images/mirror.txt")
                .contains(Postgres.IMAGE)
                .contains(ryuk());
    }

    /**
     * The clean-up container Testcontainers starts before the first container of a run: its image is set inside its
     * package-private {@code RyukContainer} (the configuration's {@code ryuk.container.image} only names a default).
     */
    private static String ryuk() {
        try {
            java.lang.reflect.Constructor<?> c =
                    Class.forName("org.testcontainers.utility.RyukContainer").getDeclaredConstructor();
            c.setAccessible(true);
            try (org.testcontainers.containers.GenericContainer<?> container =
                    (org.testcontainers.containers.GenericContainer<?>) c.newInstance()) {
                return container.getDockerImageName();
            }
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Testcontainers' RyukContainer changed: name its image another way", e);
        }
    }

    @Test
    void everyImageIsNamedWithItsTag() throws IOException {
        assertThat(mirrored()).allSatisfy(image -> assertThat(image).matches("[a-z0-9./-]+:[A-Za-z0-9_.-]+"));
    }
}

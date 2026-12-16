/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import org.junit.jupiter.api.Assumptions;

/**
 * Tests that need Docker: skipped where Docker is missing (a contributor's laptop), a failure where it is required
 * ({@code -Dradiusward.require.docker=true}, set by CI), so they can never silently not run there. One copy for every
 * module.
 */
public final class DockerRequirement {

    private DockerRequirement() {}

    /** As {@link #check(boolean, boolean)} for this machine's Docker and this run's {@code radiusward.require.docker}. */
    public static void check() {
        check(
                org.testcontainers.DockerClientFactory.instance().isDockerAvailable(),
                Boolean.getBoolean("radiusward.require.docker"));
    }

    /** Returns when Docker is there; aborts the test when it is not and not required; fails when it is required. */
    public static void check(boolean dockerAvailable, boolean required) {
        if (dockerAvailable) {
            return;
        }
        if (required) {
            throw new IllegalStateException("Docker is required (radiusward.require.docker=true) but not available");
        }
        Assumptions.abort("Docker not available: tests skipped");
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

/** Values read from a {@code /metrics} text, for tests that wait for something to be counted instead of sleeping. */
final class MetricsText {

    private MetricsText() {}

    /** The sum of the samples of {@code family} whose labels include {@code label} (e.g. {@code result="failed"}). */
    static double sum(String metrics, String family, String label) {
        double sum = 0;
        for (String line : metrics.split("\n")) {
            if (line.startsWith(family + "{") && line.contains(label)) {
                sum += Double.parseDouble(line.substring(line.lastIndexOf(' ') + 1));
            }
        }
        return sum;
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.linux;

import io.radiusward.testing.Reports;

/**
 * The figures a measuring test reports: each line printed (the CI log and Failsafe's report file, as before) and kept,
 * then attached to the published test report (ADR 0064) by {@link #attach}, from a {@code finally}, so a failed run's
 * figures are there too.
 */
final class Results {

    private final String name;
    private final StringBuilder text = new StringBuilder();

    Results(String name) {
        this.name = name;
    }

    void line(String line) {
        System.out.println(line);
        text.append(line).append('\n');
    }

    void printf(String format, Object... args) {
        line(String.format(format, args).stripTrailing());
    }

    void attach() {
        Reports.attach(name, text.toString());
    }
}

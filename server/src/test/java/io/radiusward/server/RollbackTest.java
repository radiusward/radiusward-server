/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** What a start or reload opened is closed again newest first, unless kept. */
class RollbackTest {

    private final List<String> closed = new ArrayList<>();

    private AutoCloseable part(String name) {
        return () -> closed.add(name);
    }

    @Test
    void everythingOpenedIsClosedNewestFirstEvenWhenOneFailsToClose() {
        try (Rollback opened = new Rollback()) {
            opened.add(part("stores"));
            opened.add((AutoCloseable) null); // nothing to close
            opened.add(() -> {
                throw new IllegalStateException("cannot close");
            });
            opened.onFailure(part("threads"));
        }
        assertThat(closed).containsExactly("threads", "stores");
    }

    @Test
    void nothingIsClosedOnceKept() {
        try (Rollback opened = new Rollback()) {
            opened.add(part("stores"));
            opened.keep();
        }
        assertThat(closed).isEmpty();
    }

    @Test
    void aPartHandedToItsOwnerIsClosedOnceThroughIt() {
        try (Rollback opened = new Rollback()) {
            opened.add(part("stores"));
            opened.replaceNewest(part("handler, with its stores"));
        }
        assertThat(closed).containsExactly("handler, with its stores");
    }

    @Test
    void anInterruptedCloseKeepsTheInterruptAndClosesTheRest() {
        try (Rollback opened = new Rollback()) {
            opened.add(part("driver"));
            opened.add(() -> {
                throw new InterruptedException();
            });
        }
        assertThat(Thread.interrupted())
                .as("the interrupt kept, and cleared here")
                .isTrue();
        assertThat(closed).containsExactly("driver");
    }
}

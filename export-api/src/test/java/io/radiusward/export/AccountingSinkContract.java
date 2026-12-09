/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/**
 * What every sink promises the exporter, through the sink API alone (docs/sinks/writing-a-sink.md): a new store has no
 * position and a reopened sink resumes from the one it stored; an older epoch is fenced, also after a reopen; and the
 * same batch twice leaves the position as it was. A sink's tests extend this and give {@link #openSink()}; what a sink
 * stored (rows, records, lines) they check themselves.
 */
public abstract class AccountingSinkContract {

    /** The session every batch of the contract carries. */
    private static final UUID SESSION = new UUID(1, 2);

    /** Raw attributes: User-Name alice, Framed-IP-Address 100.64.0.10. */
    private static final byte[] ALICE = {1, 7, 'a', 'l', 'i', 'c', 'e', 8, 6, 100, 64, 0, 10};

    /**
     * A sink of the kind under test, opened on this test's store in a mode with sessions and events: every call in
     * one test reaches the same store, and each test starts on a fresh one.
     */
    protected abstract AccountingSink openSink() throws Exception;

    /** One event and the session it updates, from {@code from} to {@code to}. */
    protected static Batch contractBatch(long epoch, long from, long to) {
        ExportEvent event = new ExportEvent(
                new UUID(9, to),
                to,
                1_767_225_600_000L + to,
                3,
                1,
                SESSION,
                "s-1",
                3,
                ExportEvent.EventOutcome.APPLIED,
                60L,
                null,
                to,
                2 * to,
                ALICE);
        SessionSnapshot session = new SessionSnapshot(
                SESSION,
                to,
                3,
                "s-1",
                SessionSnapshot.State.ACTIVE,
                SessionSnapshot.CloseCause.NONE,
                3,
                60L,
                to,
                2 * to,
                1_767_225_600_000L + to,
                1_767_225_000_000L,
                null,
                ALICE);
        return new Batch("contract", epoch, from, to, 0, List.of(event), List.of(session));
    }

    @Test
    void aNewStoreHasNoPositionAndAReopenedSinkResumesFromTheOneItStored() throws Exception {
        try (AccountingSink sink = openSink()) {
            assertThat(sink.storedPosition()).isEqualTo(-1);
            sink.write(contractBatch(1, 0, 100));
            sink.write(contractBatch(1, 100, 200));
            assertThat(sink.storedPosition()).isEqualTo(200);
        }
        try (AccountingSink again = openSink()) {
            assertThat(again.storedPosition()).isEqualTo(200);
        }
    }

    @Test
    void anOlderEpochIsFencedAlsoAfterAReopen() throws Exception {
        try (AccountingSink sink = openSink()) {
            sink.write(contractBatch(5, 0, 100));
            assertThatThrownBy(() -> sink.write(contractBatch(4, 100, 200))).isInstanceOf(FencedException.class);
        }
        try (AccountingSink again = openSink()) {
            assertThatThrownBy(() -> again.write(contractBatch(4, 100, 200))).isInstanceOf(FencedException.class);
            assertThat(again.storedPosition()).isEqualTo(100);
        }
    }

    @Test
    void theSameBatchTwiceLeavesThePositionAsItWas() throws Exception {
        try (AccountingSink sink = openSink()) {
            sink.write(contractBatch(1, 0, 100));
            sink.write(contractBatch(1, 0, 100));
            assertThat(sink.storedPosition()).isEqualTo(100);
        }
    }
}

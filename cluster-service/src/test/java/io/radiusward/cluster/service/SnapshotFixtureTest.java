/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.cluster.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Properties;
import java.util.Random;
import java.util.stream.Stream;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/**
 * Snapshots written by released versions restore in this one. {@code snapshots/<release>.snapshot} holds a snapshot a
 * release wrote of the state built here (sessions, duplicates, an Accounting-On, the state version activated), and
 * {@code <release>.properties} what that state was; a member upgraded to this code starts from such a snapshot. A
 * change that cannot read one breaks upgrades from that release. {@code -Dsnapshot.release=<version>} writes this
 * code's snapshot as a new fixture, at a release.
 */
class SnapshotFixtureTest {

    private static final Path DIR = Path.of("src/test/resources/snapshots");

    /**
     * The state every fixture records: the same events in every release, and what a release added since; from 0.5.0
     * TACACS+ accounting records (ADR 0070), whose keys the exact-key window keeps.
     */
    private static AccountingStateMachine state() {
        AccountingStateMachine sm = DuplicatesPropertyTest.run(DuplicatesPropertyTest.cleanStream(new Random(7), 300));
        MachineEvents.apply(sm, 0, 0, 11, 12, 1, AccountingStateMachine.STATUS_ACCOUNTING_ON, 0, 0, 0, 0, 0, 5_000_000);
        for (int m = 0; m < 3; m++) {
            sm.export().memberPosition(m, 100);
            sm.reportMemberVersion(m, AccountingStateMachine.STATE_VERSION, 3, false);
        }
        sm.activateVersion(AccountingStateMachine.STATE_VERSION);
        sm.tacacsAccounting(0x7ac0_0000_0000_0001L, 0xa1, 1, 6_000_000);
        sm.tacacsAccounting(0x7ac0_0000_0000_0001L, 0xa2, 2, 6_000_500);
        sm.tacacsAccounting(0x7ac0_0000_0000_0001L, 0xa1, 2, 6_001_000); // sent again: a duplicate
        sm.timerScheduled(true);
        return sm;
    }

    private static Properties facts(AccountingStateMachine sm) {
        Properties p = new Properties();
        p.setProperty("digest", Long.toHexString(sm.digest()));
        p.setProperty("applied", Long.toString(sm.applied()));
        p.setProperty("duplicates", Long.toString(sm.duplicates()));
        p.setProperty("sessions", Long.toString(sm.store().size()));
        p.setProperty("activeSessions", Long.toString(sm.store().activeCount()));
        p.setProperty("window", Long.toString(sm.window().size()));
        p.setProperty("activeVersion", Integer.toString(sm.versions().active()));
        p.setProperty("timerScheduled", Boolean.toString(sm.timerScheduled()));
        return p;
    }

    @Test
    void snapshotsOfReleasedVersionsRestore() throws Exception {
        String release = System.getProperty("snapshot.release", "");
        if (!release.isBlank()) {
            write(release);
        }
        List<Path> fixtures;
        try (Stream<Path> files = Files.list(DIR)) {
            fixtures = files.filter(f -> f.toString().endsWith(".snapshot"))
                    .sorted()
                    .toList();
        }
        assertThat(fixtures).as("snapshots of released versions").isNotEmpty();
        for (Path fixture : fixtures) {
            AccountingStateMachine restored = new AccountingStateMachine(
                    AccountingStateMachine.Settings.defaults(1_000_000), AccountingStateMachine.STATE_VERSION);
            SnapshotCodec codec = new SnapshotCodec();
            try (DataInputStream in = new DataInputStream(Files.newInputStream(fixture))) {
                int messages = in.readInt();
                for (int i = 0; i < messages; i++) {
                    byte[] m = in.readNBytes(in.readInt());
                    codec.onMessage(restored, new UnsafeBuffer(m), 0, m.length);
                }
            }
            assertThat(codec.complete()).as(fixture + " complete").isTrue();
            Properties expected = new Properties();
            try (var in = Files.newBufferedReader(
                    fixture.resolveSibling(fixture.getFileName().toString().replace(".snapshot", ".properties")))) {
                expected.load(in);
            }
            assertThat(facts(restored))
                    .as(fixture + " restores the state it recorded")
                    .isEqualTo(expected);
        }
    }

    private static void write(String release) throws Exception {
        AccountingStateMachine sm = state();
        List<byte[]> messages = new ArrayList<>();
        new SnapshotCodec().write(sm, (buffer, offset, length) -> {
            byte[] copy = new byte[length];
            buffer.getBytes(offset, copy);
            messages.add(copy);
        });
        try (DataOutputStream out = new DataOutputStream(Files.newOutputStream(DIR.resolve(release + ".snapshot")))) {
            out.writeInt(messages.size());
            for (byte[] m : messages) {
                out.writeInt(m.length);
                out.write(m);
            }
        }
        try (var out = Files.newBufferedWriter(DIR.resolve(release + ".properties"))) {
            facts(sm).store(out, "the state radiusward " + release + " wrote in " + release + ".snapshot");
        }
    }
}

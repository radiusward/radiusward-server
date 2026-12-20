/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.client.PacketBuilder;
import io.radiusward.radius.codec.RadiusPacket;
import java.net.InetAddress;
import java.util.Set;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/** Per NAS entry counters and the unknown senders' tables (ADR 0075). */
class NasActivityTest {

    private final NasActivity activity = new NasActivity();
    private final NasClient wlc = NasClient.builder("wlc", 1).build();

    private static RadiusPacket request(String nasIdentifier) {
        PacketBuilder b = PacketBuilder.accessRequest(1).attribute(1, "nemo");
        if (nasIdentifier != null) {
            b.attribute(32, nasIdentifier);
        }
        byte[] bytes = b.secret(new byte[] {1}).build();
        RadiusPacket p = new RadiusPacket();
        p.wrap(new UnsafeBuffer(bytes), 0, bytes.length);
        return p;
    }

    @Test
    void anEntrysRequestsAndDecisionsAreCountedWithTheLastAndWhereFrom() throws Exception {
        activity.request(wlc, InetAddress.getByName("10.0.4.12"), false, 1_000);
        activity.request(wlc, InetAddress.getByName("10.0.4.13"), true, 2_000);
        activity.decided(wlc, AccessHandler.ACCEPT);
        activity.decided(wlc, AccessHandler.REJECT);
        activity.decided(wlc, AccessHandler.CHALLENGE); // neither
        assertThat(activity.of("wlc")).isEqualTo(new NasActivity.Snapshot(1, 1, 1, 1, 2_000, "10.0.4.13"));
        activity.request(wlc, null, false, 3_000); // a stream: no address, the last kept
        assertThat(activity.of("wlc").lastFrom()).isEqualTo("10.0.4.13");
        assertThat(activity.of("other")).isEqualTo(NasActivity.Snapshot.NONE);
        activity.keepOnly(Set.of("other"));
        assertThat(activity.of("wlc")).as("removed by a reload: forgotten").isEqualTo(NasActivity.Snapshot.NONE);
    }

    @Test
    void anUnknownSenderIsListedWithWhatItLookedLikeTheLatestFirst() throws Exception {
        NasActivity.Senders access = activity.accessSenders();
        activity.unknown(
                access, InetAddress.getByName("10.0.6.33"), 1, NasActivity.ACCESS, request("access-sw-15"), 10);
        activity.unknown(
                access, InetAddress.getByName("10.0.6.33"), 1, NasActivity.ACCESS, request("access-sw-15"), 20);
        activity.unknown(
                activity.accountingSenders(),
                InetAddress.getByName("198.51.100.77"),
                0,
                NasActivity.ACCOUNTING,
                request(null),
                30);
        activity.unknown(access, InetAddress.getByName("2001:db8::1"), 0, NasActivity.ACCESS, request(null), 40);
        assertThat(activity.unknown(i -> i == 1 ? "harbour" : "default"))
                .containsExactly(
                        new NasActivity.Unknown("198.51.100.77", "default", "Accounting-Request", 1, 30, ""),
                        new NasActivity.Unknown("10.0.6.33", "harbour", "Access-Request", 2, 20, "access-sw-15"));
        assertThat(activity.unknown6()).as("IPv6: counted, not listed").isEqualTo(1);
    }

    @Test
    void aFullTableGivesItsOldestSlotToANewSender() throws Exception {
        NasActivity.Senders access = activity.accessSenders();
        for (int i = 0; i < NasActivity.SLOTS; i++) {
            activity.unknown(
                    access, InetAddress.getByName("10.1.0." + i), 0, NasActivity.ACCESS, request(null), 100 + i);
        }
        activity.unknown(
                access, InetAddress.getByName("10.2.0.1"), 0, NasActivity.ACCESS, request("x".repeat(100)), 500);
        var listed = activity.unknown(i -> "default");
        assertThat(listed).hasSize(NasActivity.SLOTS);
        assertThat(listed).as("the oldest gone").noneMatch(u -> u.address().equals("10.1.0.0"));
        assertThat(listed.getFirst().address()).isEqualTo("10.2.0.1");
        assertThat(listed.getFirst().nasIdentifier())
                .as("kept up to its limit")
                .hasSize(NasActivity.NAS_IDENTIFIER_MAX);
    }

    @Test
    void whatAServerWroteBeforeItStartedIsGoneOnFromAndOnlyChangesAreWrittenAgain() throws Exception {
        java.time.Instant earlier = java.time.Instant.ofEpochMilli(500);
        activity.restore(
                java.util.List.of(new NasActivityRows.Activity(1, "wlc", 10, 20, 8, 2, earlier, "10.0.4.9")),
                java.util.List.of());
        assertThat(activity.of("wlc")).isEqualTo(new NasActivity.Snapshot(10, 20, 8, 2, 500, "10.0.4.9"));
        assertThat(activity.changed(1)).as("nothing new since it was written").isEmpty();
        activity.request(wlc, InetAddress.getByName("10.0.4.12"), false, 1_000);
        activity.decided(wlc, AccessHandler.ACCEPT);
        var changed = activity.changed(1);
        assertThat(changed).singleElement().satisfies(r -> {
            assertThat(r.access()).isEqualTo(11);
            assertThat(r.accepted()).isEqualTo(9);
            assertThat(r.lastFrom()).isEqualTo("10.0.4.12");
        });
        activity.written(changed);
        assertThat(activity.changed(1))
                .as("written: not again until it changes")
                .isEmpty();
        activity.keepOnly(Set.of());
        assertThat(activity.rows(1))
                .as("removed by a reload: its earlier counts too")
                .isEmpty();
    }

    @Test
    void everyServersRowsAddUpWithTheLatestRequestOfAny() {
        java.time.Instant t1 = java.time.Instant.ofEpochMilli(1_000);
        java.time.Instant t2 = java.time.Instant.ofEpochMilli(2_000);
        var totals = NasActivityRows.total(java.util.List.of(
                new NasActivityRows.Activity(1, "wlc", 1, 2, 1, 0, t2, "10.0.4.12"),
                new NasActivityRows.Activity(2, "wlc", 5, 7, 4, 1, t1, "10.0.4.13"),
                new NasActivityRows.Activity(2, "core", 3, 0, 3, 0, null, null)));
        assertThat(totals.get("wlc")).isEqualTo(new NasActivity.Snapshot(6, 9, 5, 1, 2_000, "10.0.4.12"));
        assertThat(totals.get("core")).isEqualTo(new NasActivity.Snapshot(3, 0, 3, 0, 0, ""));
        var unknown = NasActivityRows.unknownTotal(java.util.List.of(
                new NasActivityRows.Unknown(1, "10.0.6.33", "harbour", "Access-Request", 2, t1, ""),
                new NasActivityRows.Unknown(2, "10.0.6.33", "harbour", "Accounting-Request", 3, t2, "sw-15"),
                new NasActivityRows.Unknown(2, "198.51.100.7", "default", "Access-Request", 1, t1, "")));
        assertThat(unknown.getFirst())
                .isEqualTo(new NasActivity.Unknown("10.0.6.33", "harbour", "Accounting-Request", 5, 2_000, "sw-15"));
        assertThat(unknown).hasSize(2);
    }
}

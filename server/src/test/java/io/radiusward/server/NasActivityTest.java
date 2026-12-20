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
        assertThat(listed).noneMatch(u -> u.address().equals("10.1.0.0")).as("the oldest gone");
        assertThat(listed.getFirst().address()).isEqualTo("10.2.0.1");
        assertThat(listed.getFirst().nasIdentifier())
                .as("kept up to its limit")
                .hasSize(NasActivity.NAS_IDENTIFIER_MAX);
    }
}

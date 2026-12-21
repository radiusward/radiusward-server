/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.client.PacketBuilder;
import io.radiusward.radius.codec.RadiusPacket;
import java.net.InetAddress;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/** The devices listed behind the NAS entries that tell them apart by MAC (ADR 0077). */
class NasDevicesTest {

    private final NasDevices devices = new NasDevices();
    private final NasClient hotel = NasClient.builder("hotel", 1)
            .identity(NasClient.Identity.CALLED_STATION_ID)
            .build();

    private static long mac(String called) {
        byte[] bytes = PacketBuilder.accessRequest(1)
                .attribute(30, called)
                .secret(new byte[] {1})
                .build();
        RadiusPacket p = new RadiusPacket();
        p.wrap(new UnsafeBuffer(bytes), 0, bytes.length);
        return DeviceIdentity.mac(p);
    }

    @Test
    void aMacInCalledStationIdIsANumberInAnyNotationWithItsSsidDropped() {
        long a = mac("A4-83-E7-00-11-22:Harbour-Guest");
        assertThat(a).isEqualTo(0xa483e7001122L);
        assertThat(mac("a4:83:e7:00:11:22")).isEqualTo(a);
        assertThat(mac("a483.e700.1122")).isEqualTo(a);
        assertThat(mac("lobby-ap")).as("not a MAC").isEqualTo(-1);
        assertThat(mac("a4:83:e7:00:11")).as("too short").isEqualTo(-1);
        assertThat(mac("a4:83:e7:00:11:22x"))
                .as("more than a MAC before the SSID")
                .isEqualTo(-1);
        byte[] none = PacketBuilder.accessRequest(1)
                .attribute(1, "nemo")
                .secret(new byte[] {1})
                .build();
        RadiusPacket p = new RadiusPacket();
        p.wrap(new UnsafeBuffer(none), 0, none.length);
        assertThat(DeviceIdentity.mac(p)).as("no Called-Station-Id").isEqualTo(-1);
        assertThat(NasDevices.colons(NasDevices.hex(0x0000e7001122L))).isEqualTo("00:00:e7:00:11:22");
    }

    @Test
    void eachDevicesRequestsAndDecisionsAreCountedWithItsFirstAndLastRequest() throws Exception {
        long ap = 0xa483e7001122L;
        devices.request(hotel, ap, InetAddress.getByName("81.2.69.161"), false, false, 1_000);
        devices.request(hotel, ap, InetAddress.getByName("81.2.69.162"), true, true, 2_000);
        devices.decided(hotel, ap, AccessHandler.ACCEPT);
        devices.decided(hotel, ap, AccessHandler.REJECT);
        devices.decided(hotel, ap, AccessHandler.CHALLENGE); // neither
        devices.decided(hotel, 0x1L, AccessHandler.ACCEPT); // never sent a verified request: not listed by a decision
        devices.request(hotel, -1, null, false, false, 3_000); // no MAC in the request: not counted
        assertThat(devices.rows(7))
                .containsExactly(new NasDevices.Row(
                        7,
                        "hotel",
                        "a483e7001122",
                        Instant.ofEpochMilli(1_000),
                        Instant.ofEpochMilli(2_000),
                        "81.2.69.162",
                        1,
                        1,
                        1,
                        1,
                        0,
                        "previous"));
        devices.keepOnly(Set.of("other"));
        assertThat(devices.rows(7)).as("removed by a reload: forgotten").isEmpty();
    }

    @Test
    void aFullTableCountsNewDevicesWithoutListingThem() {
        devices.max(3);
        for (long m = 1; m <= 5; m++) {
            devices.request(hotel, m, null, false, false, m);
        }
        devices.request(hotel, 1, null, false, false, 9); // a listed one goes on being counted
        assertThat(devices.rows(1)).hasSize(3);
        assertThat(devices.notListed("hotel")).isEqualTo(2);
        NasDevices none = new NasDevices();
        none.max(0);
        none.request(hotel, 1, null, false, false, 1);
        assertThat(none.rows(1)).as("max 0 lists none").isEmpty();
    }

    @Test
    void threadsCountingTheSameDevicesAtOnceListEachOnceWithEveryRequest() throws Exception {
        int threads = 8;
        int macs = 500;
        int rounds = 20;
        CountDownLatch start = new CountDownLatch(1);
        List<Thread> all = new ArrayList<>();
        for (int t = 0; t < threads; t++) {
            Thread thread = new Thread(() -> {
                try {
                    start.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                for (int r = 0; r < rounds; r++) {
                    for (long m = 0; m < macs; m++) {
                        devices.request(hotel, m, null, false, false, 1);
                    }
                }
            });
            thread.start();
            all.add(thread);
        }
        start.countDown();
        for (Thread t : all) {
            t.join();
        }
        List<NasDevices.Row> rows = devices.rows(1);
        assertThat(rows).as("MAC 0 included: each once").hasSize(macs);
        assertThat(rows).allSatisfy(r -> assertThat(r.access()).isEqualTo((long) threads * rounds));
    }

    @Test
    void whatWasWrittenBeforeAStartGoesOnAndOnlyChangedRowsAreWrittenAgain() {
        NasDevices.Row before = new NasDevices.Row(
                1,
                "hotel",
                "000000000001",
                Instant.ofEpochMilli(10),
                Instant.ofEpochMilli(20),
                "81.2.69.161",
                5,
                6,
                3,
                2,
                0,
                "current");
        NasDevices.Row silent = new NasDevices.Row(
                1,
                "hotel",
                "000000000002",
                Instant.ofEpochMilli(10),
                Instant.ofEpochMilli(30),
                "",
                1,
                0,
                1,
                0,
                0,
                "current");
        devices.restore(List.of(before, silent));
        assertThat(devices.changed(1)).as("as written").isEmpty();
        devices.request(hotel, 1, null, true, false, 100);
        assertThat(devices.changed(1))
                .containsExactly(new NasDevices.Row(
                        1,
                        "hotel",
                        "000000000001",
                        Instant.ofEpochMilli(10),
                        Instant.ofEpochMilli(100),
                        "81.2.69.161",
                        5,
                        7,
                        3,
                        2,
                        0,
                        "current"));
        devices.written(devices.changed(1));
        assertThat(devices.changed(1)).isEmpty();
        assertThat(devices.rows(1)).as("the silent one kept").contains(silent);
    }

    @Test
    void aBlockedDeviceIsRefusedAndWhereUnknownOnesAreSoIsEveryDeviceNotRegistered() {
        long lobby = 0xa483e7001122L;
        long cafe = 0xf09fc2417a03L;
        long stranger = 0xdca6329e11feL;
        assertThat(devices.refuses(hotel, stranger, false))
                .as("nothing registered, unknown allowed")
                .isFalse();
        assertThat(devices.refuses(hotel, stranger, true))
                .as("nothing registered, unknown refused")
                .isTrue();
        assertThat(devices.registrations(List.of(
                        new NasDevices.Registration("hotel", "a483e7001122", "lobby-ap-1", "registered", null, "t"),
                        new NasDevices.Registration("hotel", "f09fc2417a03", "cafe-ap", "blocked", null, "t"),
                        new NasDevices.Registration("other", "dca6329e11fe", "", "registered", null, "t"))))
                .isTrue();
        assertThat(devices.registrations(devices.registrations()))
                .as("the same again: unchanged")
                .isFalse();
        assertThat(devices.refuses(hotel, lobby, true)).as("registered").isFalse();
        assertThat(devices.refuses(hotel, cafe, false))
                .as("blocked, even where unknown ones are allowed")
                .isTrue();
        assertThat(devices.refuses(hotel, stranger, false)).isFalse();
        assertThat(devices.refuses(hotel, stranger, true))
                .as("registered behind another entry only")
                .isTrue();
        assertThat(devices.refuses(hotel, -1, true))
                .as("no MAC in the request: the secret verified it")
                .isFalse();
        devices.request(hotel, cafe, null, false, false, 1);
        devices.refused(hotel, cafe);
        devices.refused(hotel, stranger); // never listed: nothing to count it on
        assertThat(devices.rows(1))
                .singleElement()
                .satisfies(r -> assertThat(r.refused()).isEqualTo(1));
    }

    @Test
    void theLimitOfListedDevicesIsReadWithinItsRange() {
        assertThat(NasDevices.maxOf(io.radiusward.common.config.Config.of(java.util.Map.of())))
                .isEqualTo(NasDevices.DEFAULT_MAX);
        assertThat(NasDevices.maxOf(
                        io.radiusward.common.config.Config.of(java.util.Map.of("server.nas.devices.max", "0"))))
                .as("none listed")
                .isZero();
        assertThat(NasDevices.maxOf(
                        io.radiusward.common.config.Config.of(java.util.Map.of("server.nas.devices.max", "65536"))))
                .isEqualTo(65_536);
        for (String bad : List.of("-1", "65537", "many")) {
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> NasDevices.maxOf(
                            io.radiusward.common.config.Config.of(java.util.Map.of("server.nas.devices.max", bad))))
                    .as(bad)
                    .isInstanceOf(io.radiusward.common.config.ConfigException.class)
                    .hasMessageContaining("server.nas.devices.max");
        }
    }

    @Test
    void everyServersRowsAddUpByMacTheLatestFirst() {
        Instant t = Instant.parse("2026-12-20T10:00:00Z");
        List<NasDevices.Row> rows = List.of(
                new NasDevices.Row(
                        1, "hotel", "aaaaaaaaaaaa", t, t.plusSeconds(10), "81.2.69.161", 1, 2, 1, 0, 0, "current"),
                new NasDevices.Row(
                        2,
                        "hotel",
                        "aaaaaaaaaaaa",
                        t.minusSeconds(5),
                        t.plusSeconds(20),
                        "81.2.69.162",
                        3,
                        4,
                        2,
                        1,
                        0,
                        "previous"),
                new NasDevices.Row(1, "hotel", "bbbbbbbbbbbb", t, t.plusSeconds(15), "", 1, 0, 0, 1, 0, "current"),
                new NasDevices.Row(1, "other", "cccccccccccc", t, t, "", 1, 0, 0, 0, 0, "current"));
        assertThat(NasDevices.total("hotel", rows))
                .containsExactly(
                        new NasDevices.Device(
                                "aaaaaaaaaaaa",
                                t.minusSeconds(5),
                                t.plusSeconds(20),
                                "81.2.69.162",
                                4,
                                6,
                                3,
                                1,
                                0,
                                "previous"),
                        new NasDevices.Device("bbbbbbbbbbbb", t, t.plusSeconds(15), "", 1, 0, 0, 1, 0, "current"));
    }
}

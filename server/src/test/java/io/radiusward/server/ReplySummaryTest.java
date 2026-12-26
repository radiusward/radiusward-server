/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.radius.codec.RadiusPacket;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

class ReplySummaryTest {

    private static byte[] attribute(int type, byte[] value) {
        byte[] out = new byte[value.length + 2];
        out[0] = (byte) type;
        out[1] = (byte) out.length;
        System.arraycopy(value, 0, out, 2, value.length);
        return out;
    }

    private static byte[] text(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static String summary(byte[]... attributes) {
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        all.writeBytes(new byte[RadiusPacket.HEADER_LENGTH]);
        for (byte[] a : attributes) {
            all.writeBytes(a);
        }
        byte[] packet = all.toByteArray();
        return ReplySummary.of(new UnsafeBuffer(packet), packet.length - RadiusPacket.HEADER_LENGTH);
    }

    @Test
    void theVlanTimeoutFilterAndAddressInThatOrder() {
        assertThat(summary(
                        attribute(8, new byte[] {10, 20, 0, (byte) 254}),
                        attribute(64, new byte[] {1, 0, 0, 13}), // Tunnel-Type: not summarized
                        attribute(81, new byte[] {1, '1', '2', '0'}), // tagged
                        attribute(11, text("staff")),
                        attribute(27, new byte[] {0, 0, 0x70, unsigned(0x80)})))
                .isEqualTo("VLAN 120 · Session-Timeout 28800 s · Filter-Id staff · IP 10.20.0.254");
        assertThat(summary(attribute(81, text("guests")))).as("untagged").isEqualTo("VLAN guests");
        assertThat(summary(attribute(81, new byte[] {0x00, '1', '2'})))
                .as("RFC 2868: a first byte up to 0x1F is a tag, 0x00 too")
                .isEqualTo("VLAN 12");
        assertThat(summary(attribute(81, new byte[] {0x20, '1'})))
                .as("0x20 and above: part of the value")
                .isEqualTo("VLAN  1");
        assertThat(summary(attribute(27, new byte[] {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF})))
                .as("unsigned")
                .isEqualTo("Session-Timeout 4294967295 s");
        assertThat(summary(attribute(25, text("class")), attribute(18, text("Welcome"))))
                .as("nothing it names")
                .isNull();
        assertThat(summary()).isNull();
    }

    @Test
    void malformedOrOddValuesAreLeftOut() {
        assertThat(summary(attribute(27, new byte[] {0, 1}), attribute(8, new byte[] {1, 2, 3})))
                .as("not four bytes")
                .isNull();
        assertThat(summary(attribute(11, text("staff")), new byte[] {27, 1}))
                .as("a length below two ends the reading, what came before stays")
                .isEqualTo("Filter-Id staff");
        assertThat(summary(attribute(11, text("staff")), new byte[] {8, 6, 1}))
                .as("an attribute past the end")
                .isEqualTo("Filter-Id staff");
        assertThat(summary(attribute(81, new byte[0]))).as("an empty VLAN").isEqualTo("VLAN ");
    }

    /** A Vendor-Specific attribute holding {@code subs}, each already a type, a length and its value. */
    private static byte[] vendorSpecific(int vendor, byte[]... subs) {
        ByteArrayOutputStream v = new ByteArrayOutputStream();
        v.writeBytes(new byte[] {(byte) (vendor >>> 24), (byte) (vendor >>> 16), (byte) (vendor >>> 8), (byte) vendor});
        for (byte[] sub : subs) {
            v.writeBytes(sub);
        }
        return attribute(26, v.toByteArray());
    }

    private static byte[] number(long n) {
        return new byte[] {(byte) (n >>> 24), (byte) (n >>> 16), (byte) (n >>> 8), (byte) n};
    }

    @Test
    void theSpeedFromWisprHuaweiOrMikrotik() {
        assertThat(summary(
                        attribute(8, new byte[] {10, 20, 0, 9}),
                        vendorSpecific(14122, attribute(8, number(10_000_000)), attribute(7, number(2_000_000))),
                        attribute(81, text("130"))))
                .as("WISPr's Bandwidth-Max-Down and -Up, before the address")
                .isEqualTo("VLAN 130 · Speed 10 Mbit/s down, 2 Mbit/s up · IP 10.20.0.9");
        assertThat(summary(vendorSpecific(2011, attribute(5, number(512_000)), attribute(2, number(256_000)))))
                .as("Huawei: Output-Average-Rate to the user is down, Input-Average-Rate up")
                .isEqualTo("Speed 512 kbit/s down, 256 kbit/s up");
        assertThat(summary(vendorSpecific(14122, attribute(7, number(1_000_000)))))
                .as("up only")
                .isEqualTo("Speed 1 Mbit/s up");
        assertThat(summary(vendorSpecific(14988, attribute(8, text("2M/10M")))))
                .as("MikroTik's Rate-Limit in its own words")
                .isEqualTo("Rate-Limit 2M/10M");
        assertThat(summary(
                        vendorSpecific(9, attribute(1, text("ip:rate-limit=x"))),
                        vendorSpecific(14122, attribute(1, text("isp")))))
                .as("another vendor, or another WISPr attribute: not summarized")
                .isNull();
    }

    @Test
    void oneVendorsSpeedNeverMixedWithAnothersAndRateLimitBesideIt() {
        assertThat(summary(
                        vendorSpecific(2011, attribute(2, number(256_000))),
                        vendorSpecific(14122, attribute(8, number(10_000_000)))))
                .as("WISPr's down, Huawei's up: WISPr's pair only, not one line of both")
                .isEqualTo("Speed 10 Mbit/s down");
        assertThat(summary(
                        vendorSpecific(14988, attribute(8, text("2M/10M"))),
                        vendorSpecific(14122, attribute(8, number(10_000_000)))))
                .as("MikroTik's Rate-Limit stays beside another vendor's speed")
                .isEqualTo("Speed 10 Mbit/s down · Rate-Limit 2M/10M");
        assertThat(summary(
                        vendorSpecific(14122, attribute(8, number(1_000_000))),
                        vendorSpecific(14122, attribute(8, number(2_000_000)))))
                .as("a second of one attribute: the last")
                .isEqualTo("Speed 2 Mbit/s down");
    }

    @Test
    void aControlCharacterInAValueIsAQuestionMark() {
        assertThat(summary(attribute(11, new byte[] {'s', 0, 't', 0x1B, 'f', 0x7F})))
                .as("a NUL would fail the log's batch in PostgreSQL")
                .isEqualTo("Filter-Id s?t?f?");
        assertThat(summary(vendorSpecific(14988, attribute(8, new byte[] {'2', 'M', '\n', '1'}))))
                .isEqualTo("Rate-Limit 2M?1");
    }

    @Test
    void aMalformedVendorAttributeIsLeftOutTheRestKept() {
        assertThat(summary(attribute(11, text("staff")), attribute(26, new byte[] {0, 0, 0x37})))
                .as("too short for a vendor and one attribute")
                .isEqualTo("Filter-Id staff");
        assertThat(summary(
                        vendorSpecific(14122, attribute(8, number(5_000_000)), new byte[] {7, 9, 1}),
                        attribute(11, text("staff"))))
                .as("a vendor attribute past its end: what was read before stays, and so do the attributes after")
                .isEqualTo("Filter-Id staff · Speed 5 Mbit/s down");
        assertThat(summary(vendorSpecific(14122, attribute(8, new byte[] {1, 2}))))
                .as("not four bytes")
                .isNull();
    }

    @Test
    void ratesInTheLargestWholeUnit() {
        assertThat(ReplySummary.rate(1_000_000_000)).isEqualTo("1 Gbit/s");
        assertThat(ReplySummary.rate(100_000_000)).isEqualTo("100 Mbit/s");
        assertThat(ReplySummary.rate(1_500_000)).isEqualTo("1500 kbit/s");
        assertThat(ReplySummary.rate(1_500)).isEqualTo("1500 bit/s");
        assertThat(ReplySummary.rate(0)).isEqualTo("0 bit/s");
        assertThat(ReplySummary.rate(4_294_967_295L)).as("unsigned").isEqualTo("4294967295 bit/s");
    }

    private static byte unsigned(int b) {
        return (byte) b;
    }
}

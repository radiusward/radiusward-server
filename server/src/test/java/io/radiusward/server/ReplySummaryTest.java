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

    private static byte unsigned(int b) {
        return (byte) b;
    }
}

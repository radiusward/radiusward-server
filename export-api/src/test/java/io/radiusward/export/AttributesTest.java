/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.codec.RadiusPacketEncoder;
import io.radiusward.radius.dictionary.DictionaryLoader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Set;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

class AttributesTest {

    private static final Attributes ATTRIBUTES = new Attributes(DictionaryLoader.loadBundled());

    /** The attribute section of an Accounting-Request built with the codec's encoder. */
    private static byte[] section() {
        UnsafeBuffer buffer = new UnsafeBuffer(new byte[RadiusPacket.MAX_LENGTH]);
        RadiusPacketEncoder encoder = new RadiusPacketEncoder().wrap(buffer, 0);
        encoder.header(RadiusCode.ACCOUNTING_REQUEST, 1);
        encoder.attribute(40, new byte[] {0, 0, 0, 3}); // Acct-Status-Type = Interim-Update
        encoder.attribute(1, "alice@example.net".getBytes(StandardCharsets.US_ASCII));
        encoder.attribute(8, new byte[] {100, 64, 0, 10}); // Framed-IP-Address
        encoder.attribute(4, new byte[] {(byte) 192, 0, 2, 1}); // NAS-IP-Address
        encoder.attribute(61, new byte[] {0, 0, 0, 5}); // NAS-Port-Type = Virtual
        encoder.attribute(25, new byte[] {1, 2}); // Class, binary
        encoder.attribute(25, new byte[] {3, 4}); // Class again
        encoder.attribute(49, new byte[] {0, 0, 0, 1}); // Acct-Terminate-Cause = User-Request
        encoder.attribute(50, "ms-7f3a".getBytes(StandardCharsets.US_ASCII)); // Acct-Multi-Session-Id
        encoder.vendorAttribute(9, 1, "a=1".getBytes(StandardCharsets.US_ASCII)); // Cisco-AVPair
        encoder.vendorAttribute(9, 1, "b=2".getBytes(StandardCharsets.US_ASCII));
        encoder.vendorAttribute(64999, 7, "x".getBytes(StandardCharsets.US_ASCII)); // unknown vendor
        int length = encoder.finish();
        return Arrays.copyOfRange(buffer.byteArray(), RadiusPacket.HEADER_LENGTH, length);
    }

    @Test
    void commonValuesForTypedColumns() {
        Attributes.Common common = ATTRIBUTES.common(section());
        assertThat(common.userName()).isEqualTo("alice@example.net");
        assertThat(common.framedIp()).isEqualTo("100.64.0.10");
        assertThat(common.nasIp()).isEqualTo("192.0.2.1");
        assertThat(common.terminateCause()).isEqualTo(1);
        assertThat(common.callingStationId()).isNull();
        assertThat(common.acctMultiSessionId()).isEqualTo("ms-7f3a");
        assertThat(ATTRIBUTES.json(section(), Attributes.COMMON_NAMES)).doesNotContain("Acct-Multi-Session-Id");
        assertThat(ATTRIBUTES.common(null).userName()).isNull();
    }

    @Test
    void canonicalJsonUsesArraysNamesAndBase64() {
        String json = ATTRIBUTES.json(section(), Set.of());
        assertThat(json)
                .startsWith("{\"Acct-Status-Type\":[\"Interim-Update\"]")
                .contains("\"User-Name\":[\"alice@example.net\"]")
                .contains("\"Framed-IP-Address\":[\"100.64.0.10\"]")
                .contains("\"NAS-Port-Type\":[\"Virtual\"]")
                .contains("\"Class\":[{\"base64\":\"AQI=\"},{\"base64\":\"AwQ=\"}]")
                .contains("\"Cisco.AVPair\":[\"a=1\",\"b=2\"]")
                .contains("\"Vendor-64999-Attr-7\":[{\"base64\":\"eA==\"}]");
    }

    @Test
    void residualJsonLeavesOutTypedColumns() {
        String json = ATTRIBUTES.json(section(), Attributes.COMMON_NAMES);
        assertThat(json)
                .doesNotContain("User-Name")
                .doesNotContain("Acct-Status-Type")
                .contains("NAS-Port-Type");
        assertThat(ATTRIBUTES.json(new byte[0], Set.of())).isNull();
    }

    private static String text(byte[] raw, Attributes.Fields f, int text) {
        int at = f.offset(text);
        return at < 0
                ? null
                : new String(raw, at, f.length(text), java.nio.charset.StandardCharsets.UTF_8).replace("\0", "");
    }

    private static String ip(long address) {
        return address < 0 ? null : io.radiusward.radius.codec.AttributeValues.ipv4String(address);
    }

    /** ADR 0071: fields() are where common()'s values sit, for any attribute section, malformed ones included. */
    @Test
    void fieldsLocateTheSameValuesAsCommon() {
        Attributes attributes = new Attributes(DictionaryLoader.loadBundled());
        java.util.SplittableRandom random = new java.util.SplittableRandom(13);
        int[] types = {1, 4, 8, 30, 31, 32, 49, 50, 40, 44, 26};
        for (int n = 0; n < 20_000; n++) {
            java.io.ByteArrayOutputStream section = new java.io.ByteArrayOutputStream();
            int count = random.nextInt(8);
            for (int a = 0; a < count; a++) {
                int type = types[random.nextInt(types.length)];
                int length = type == 4 || type == 8 || type == 49 ? 4 : random.nextInt(12);
                section.write(type);
                section.write(random.nextInt(20) == 0 ? random.nextInt(256) : length + 2); // sometimes a broken length
                for (int i = 0; i < length; i++) {
                    section.write(random.nextInt(4) == 0 ? random.nextInt(256) : 'a' + random.nextInt(26));
                }
            }
            byte[] raw = section.toByteArray();
            Attributes.Common c = attributes.common(raw);
            Attributes.Fields f = attributes.fields(raw);
            String at = java.util.HexFormat.of().formatHex(raw);
            assertThat(text(raw, f, Attributes.Fields.USER_NAME)).as(at).isEqualTo(c.userName());
            assertThat(text(raw, f, Attributes.Fields.NAS_IDENTIFIER)).as(at).isEqualTo(c.nasIdentifier());
            assertThat(text(raw, f, Attributes.Fields.CALLING_STATION_ID))
                    .as(at)
                    .isEqualTo(c.callingStationId());
            assertThat(text(raw, f, Attributes.Fields.CALLED_STATION_ID)).as(at).isEqualTo(c.calledStationId());
            assertThat(text(raw, f, Attributes.Fields.MULTI_SESSION_ID)).as(at).isEqualTo(c.acctMultiSessionId());
            assertThat(ip(f.framedIp())).as(at).isEqualTo(c.framedIp());
            assertThat(ip(f.nasIp())).as(at).isEqualTo(c.nasIp());
            assertThat(f.hasTerminateCause() ? f.terminateCause() : null).as(at).isEqualTo(c.terminateCause());
        }
        Attributes.Fields none = attributes.fields(null);
        assertThat(none.offset(Attributes.Fields.USER_NAME)).isEqualTo(-1);
        assertThat(none.framedIp()).isEqualTo(-1);
        assertThat(none.hasTerminateCause()).isFalse();
    }
}

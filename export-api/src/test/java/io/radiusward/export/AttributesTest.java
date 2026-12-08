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

    /** {@link Attributes#json} before X4, a string per name and value: the reference for the bytes. */
    static String reference(
            io.radiusward.radius.dictionary.Dictionary dictionary, byte[] attributes, Set<String> exclude) {
        if (attributes == null || attributes.length == 0) {
            return null;
        }
        UnsafeBuffer raw = new UnsafeBuffer(attributes);
        io.radiusward.radius.codec.AttributeCursor cursor = new io.radiusward.radius.codec.AttributeCursor(
                io.radiusward.radius.codec.VendorFormats.from(dictionary));
        cursor.wrap(raw, 0, attributes.length);
        java.util.Map<String, java.util.List<String>> values = new java.util.LinkedHashMap<>();
        while (cursor.next()) {
            io.radiusward.radius.dictionary.AttributeDef def =
                    io.radiusward.radius.codec.AttributeText.definition(dictionary, cursor);
            String name = io.radiusward.radius.codec.AttributeText.name(def, cursor);
            if (exclude.contains(name)) {
                continue;
            }
            values.computeIfAbsent(name, k -> new java.util.ArrayList<>())
                    .add(referenceValue(raw, def, cursor.valueOffset(), cursor.valueLength()));
        }
        if (values.isEmpty()) {
            return null;
        }
        StringBuilder out = new StringBuilder("{");
        boolean first = true;
        for (java.util.Map.Entry<String, java.util.List<String>> e : values.entrySet()) {
            if (!first) {
                out.append(',');
            }
            first = false;
            Json.quote(out, e.getKey());
            out.append(":[").append(String.join(",", e.getValue())).append(']');
        }
        return out.append('}').toString();
    }

    private static String referenceValue(
            UnsafeBuffer raw, io.radiusward.radius.dictionary.AttributeDef def, int offset, int length) {
        if (def != null) {
            switch (def.type()) {
                case UINT8, UINT16, UINT32, BOOL, DATE, TIME_DELTA -> {
                    long v = switch (length) {
                        case 1 -> io.radiusward.radius.codec.AttributeValues.uint8(raw, offset, length);
                        case 2 -> io.radiusward.radius.codec.AttributeValues.uint16(raw, offset, length);
                        case 4 -> io.radiusward.radius.codec.AttributeValues.uint32(raw, offset, length);
                        default -> io.radiusward.radius.codec.AttributeValues.INVALID;
                    };
                    if (v != io.radiusward.radius.codec.AttributeValues.INVALID) {
                        String name = def.valueName(v);
                        return name != null ? quotedReference(name) : Long.toString(v);
                    }
                }
                case UINT64 -> {
                    if (length == 8) {
                        return Long.toUnsignedString(
                                io.radiusward.radius.codec.AttributeValues.uint64(raw, offset, length));
                    }
                }
                case IPV4_ADDR -> {
                    long v = io.radiusward.radius.codec.AttributeValues.ipv4(raw, offset, length);
                    if (v != io.radiusward.radius.codec.AttributeValues.INVALID) {
                        return quotedReference(io.radiusward.radius.codec.AttributeValues.ipv4String(v));
                    }
                }
                case STRING -> {
                    boolean printable = true;
                    for (int i = 0; i < length; i++) {
                        int b = raw.getByte(offset + i) & 0xFF;
                        printable &= b >= 0x20 && b != 0x7F;
                    }
                    if (printable) {
                        return quotedReference(io.radiusward.radius.codec.AttributeValues.string(raw, offset, length));
                    }
                }
                default -> {}
            }
        }
        byte[] bytes = new byte[length];
        raw.getBytes(offset, bytes);
        return "{\"base64\":\"" + java.util.Base64.getEncoder().encodeToString(bytes) + "\"}";
    }

    private static String quotedReference(String s) {
        StringBuilder out = new StringBuilder();
        Json.quote(out, s);
        return out.toString();
    }

    @Test
    void jsonBytesEqualTheStringsTheyReplace() {
        io.radiusward.radius.dictionary.Dictionary dictionary = DictionaryLoader.loadBundled();
        Attributes attributes = new Attributes(dictionary);
        JsonBytes out = new JsonBytes();
        java.util.SplittableRandom random = new java.util.SplittableRandom(71);
        // (vendor, type): strings, addresses, integers with and without value names, a date, octets, IPv6 (base64),
        // a vendor's string and integer, an unknown vendor and an unknown attribute
        int[][] kinds = {
            {0, 1},
            {0, 4},
            {0, 8},
            {0, 25},
            {0, 30},
            {0, 31},
            {0, 32},
            {0, 40},
            {0, 44},
            {0, 46},
            {0, 55},
            {0, 61},
            {0, 87},
            {0, 95},
            {0, 168},
            {9, 1},
            {9, 2},
            {14988, 8},
            {2011, 10},
            {311, 25},
            {64999, 7},
            {0, 241}
        };
        byte[] alphabet = {
            'a',
            'Z',
            '0',
            ' ',
            '"',
            '\\',
            '=',
            ':',
            0x7F,
            0x1F,
            0,
            9,
            10,
            (byte) 0xC3,
            (byte) 0xA9,
            (byte) 0xE2,
            (byte) 0x82,
            (byte) 0xAC,
            (byte) 0xF0,
            (byte) 0x9F,
            (byte) 0x98,
            (byte) 0x80,
            (byte) 0xC0,
            (byte) 0xED,
            (byte) 0xA0,
            (byte) 0xFF
        };
        for (int n = 0; n < 20_000; n++) {
            UnsafeBuffer buffer = new UnsafeBuffer(new byte[RadiusPacket.MAX_LENGTH]);
            RadiusPacketEncoder encoder = new RadiusPacketEncoder().wrap(buffer, 0);
            encoder.header(RadiusCode.ACCOUNTING_REQUEST, 1);
            int count = random.nextInt(14);
            for (int a = 0; a < count; a++) {
                int[] kind = kinds[random.nextInt(kinds.length)];
                byte[] value = new byte[random.nextInt(4) == 0 ? 4 : random.nextInt(20)];
                for (int i = 0; i < value.length; i++) {
                    value[i] = random.nextInt(3) == 0
                            ? (byte) random.nextInt(256)
                            : alphabet[random.nextInt(alphabet.length)];
                }
                if (kind[0] == 0) {
                    encoder.attribute(kind[1], value);
                } else {
                    encoder.vendorAttribute(kind[0], kind[1], value);
                }
            }
            int length = encoder.finish();
            byte[] section = Arrays.copyOfRange(buffer.byteArray(), RadiusPacket.HEADER_LENGTH, length);
            if (random.nextInt(25) == 0 && section.length > 3) {
                section[random.nextInt(section.length)] = (byte) random.nextInt(256); // a broken section now and then
            }
            Set<String> exclude = random.nextBoolean() ? Attributes.COMMON_NAMES : Set.of();
            String expected = reference(dictionary, section, exclude);
            out.reset();
            boolean written = attributes.writeJson(section, exclude, out);
            String hex = java.util.HexFormat.of().formatHex(section);
            assertThat(written).as(hex).isEqualTo(expected != null);
            if (expected != null) {
                assertThat(out.toByteArray()).as(hex).isEqualTo(expected.getBytes(StandardCharsets.UTF_8));
            } else {
                assertThat(out.length()).as("nothing written: %s", hex).isZero();
            }
            assertThat(attributes.json(section, exclude)).as(hex).isEqualTo(expected);
        }
        assertThat(attributes.writeJson(null, Set.of(), out)).isFalse();
        assertThat(attributes.writeJson(new byte[0], Set.of(), out)).isFalse();
    }

    @Test
    void jsonBytesWriteNumbersAndStringsAsTheJdkDoes() {
        JsonBytes out = new JsonBytes();
        java.util.SplittableRandom random = new java.util.SplittableRandom(4648);
        long[] edges = {0, 1, 9, 10, -1, Long.MAX_VALUE, Long.MIN_VALUE, Long.MIN_VALUE + 1};
        for (long v : edges) {
            out.reset().number(v);
            assertThat(out.toString()).isEqualTo(Long.toString(v));
            out.reset().unsigned(v);
            assertThat(out.toString()).isEqualTo(Long.toUnsignedString(v));
        }
        for (int i = 0; i < 10_000; i++) {
            long v = random.nextLong();
            out.reset().number(v);
            assertThat(out.toString()).isEqualTo(Long.toString(v));
            out.reset().unsigned(v);
            assertThat(out.toString()).isEqualTo(Long.toUnsignedString(v));
        }
        char[] alphabet = {
            'a', '"', '\\', '\n', '\r', '\t', 0, 0x1F, 'é', '€', '\uD83D', '\uDE00', '\uDC00', '\uD800', 0x7F, 0x80
        };
        for (int i = 0; i < 10_000; i++) {
            char[] chars = new char[random.nextInt(16)];
            for (int j = 0; j < chars.length; j++) {
                chars[j] = alphabet[random.nextInt(alphabet.length)];
            }
            String s = new String(chars);
            out.reset().quoted(s);
            StringBuilder expected = new StringBuilder();
            Json.quote(expected, s);
            assertThat(out.toByteArray())
                    .as("%s", s)
                    .isEqualTo(expected.toString().getBytes(StandardCharsets.UTF_8));
        }
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.postgres;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.util.SplittableRandom;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** COPY text written without intermediate strings: the same values the JDK's own formatting gives. */
class CopyTextTest {

    private static String one(java.util.function.Consumer<CopyText> column) {
        CopyText t = new CopyText().reset();
        column.accept(t);
        return t.text();
    }

    @Test
    void uuidsAreWrittenAsUuidToStringDoes() {
        SplittableRandom random = new SplittableRandom(7);
        for (int i = 0; i < 10_000; i++) {
            UUID id = new UUID(random.nextLong(), random.nextLong());
            assertThat(one(t -> t.uuid(id))).isEqualTo(id.toString());
        }
        assertThat(one(t -> t.uuid(new UUID(0, 0)))).isEqualTo("00000000-0000-0000-0000-000000000000");
        assertThat(one(t -> t.uuid(null))).isEqualTo("\\N");
    }

    @Test
    void timestampsReadBackAsTheSameInstant() {
        SplittableRandom random = new SplittableRandom(11);
        long[] edges = {
            0,
            -1,
            999,
            1000,
            951_782_400_000L /* 2000-02-29 */,
            4_107_542_400_000L /* 2100-03-01 */,
            -2_208_988_800_000L /* 1900-01-01 */,
            253_402_300_799_999L /* 9999-12-31T23:59:59.999 */
        };
        for (long ms : edges) {
            assertThat(Instant.parse(one(t -> t.timestampMillis(ms)))).isEqualTo(Instant.ofEpochMilli(ms));
        }
        for (int i = 0; i < 100_000; i++) {
            long ms = random.nextLong(-2_208_988_800_000L, 253_402_300_799_999L);
            assertThat(Instant.parse(one(t -> t.timestampMillis(ms)))).isEqualTo(Instant.ofEpochMilli(ms));
            long s = Math.floorDiv(ms, 1000L);
            assertThat(one(t -> t.timestampSeconds(s)))
                    .isEqualTo(Instant.ofEpochSecond(s).toString());
        }
        assertThat(one(t -> t.timestampMillis(1_765_100_000_123L))).isEqualTo("2025-12-07T09:33:20.123Z");
        assertThat(one(t -> t.timestampMillis((Long) null))).isEqualTo("\\N");
        assertThat(one(t -> t.timestampSeconds(null))).isEqualTo("\\N");
    }

    @Test
    void daysAreTheUtcDate() {
        // from 221 BC to 9909 AD in steps of 37 days: every leap rule, years before 0 and both ends of four digits
        for (long day = -800_000; day <= 2_900_000; day += 37) {
            long ms = day * 86_400_000L + 43_200_000L;
            assertThat(one(t -> t.day(ms))).isEqualTo(LocalDate.ofEpochDay(day).toString());
        }
        assertThat(one(t -> t.day(-1))).as("one millisecond before 1970").isEqualTo("1969-12-31");
    }

    /** The column escaping the sink used before, character by character: the reference. */
    private static String reference(String value) {
        if (value == null) {
            return "\\N";
        }
        StringBuilder out = new StringBuilder();
        for (char ch : value.toCharArray()) {
            switch (ch) {
                case '\\' -> out.append("\\\\");
                case '\t' -> out.append("\\t");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\0' -> {}
                default -> out.append(ch);
            }
        }
        return out.toString();
    }

    @Test
    void textIsEscapedAsBefore() {
        String[] values = {
            null,
            "",
            "alice",
            "CORP\\alice",
            "a\tb",
            "line\nnext",
            "cr\rlf",
            "nul\0byte",
            "\\\t\n\r\0",
            "ünïcödé ✓",
            "trailing\\",
            "{\"User-Name\":\"bob\"}"
        };
        for (String v : values) {
            assertThat(one(t -> t.text(v))).as(String.valueOf(v)).isEqualTo(reference(v));
        }
        SplittableRandom random = new SplittableRandom(3);
        char[] alphabet = {'a', 'Z', '0', ' ', '\\', '\t', '\n', '\r', '\0', 'é', '"'};
        for (int i = 0; i < 5_000; i++) {
            char[] chars = new char[random.nextInt(40)];
            for (int j = 0; j < chars.length; j++) {
                chars[j] = alphabet[random.nextInt(alphabet.length)];
            }
            String v = new String(chars);
            assertThat(one(t -> t.text(v))).isEqualTo(reference(v));
        }
    }

    @Test
    void rowsAreTabSeparatedAndNumbersAndNullsWritten() {
        CopyText t = new CopyText().reset();
        t.number(42L);
        t.number((Long) null);
        t.number(Integer.valueOf(-7));
        t.number((Integer) null);
        t.raw("0");
        t.text("x");
        t.endRow();
        t.number(1);
        t.endRow();
        assertThat(t.text()).isEqualTo("42\t\\N\t-7\t\\N\t0\tx\n1\n");
    }

    @Test
    void manyRowsGrowTheBufferAndResetStartsAgain() {
        CopyText t = new CopyText().reset();
        StringBuilder expected = new StringBuilder();
        for (int i = 0; i < 20_000; i++) {
            t.number(i);
            t.text("row-" + i);
            t.endRow();
            expected.append(i).append('\t').append("row-").append(i).append('\n');
        }
        assertThat(new String(t.bytes(), 0, t.length(), StandardCharsets.UTF_8)).isEqualTo(expected.toString());
        assertThat(t.reset().length()).isZero();
    }

    /** What the sink wrote for a text attribute before ADR 0071: decoded as UTF-8, U+0000 removed, escaped, encoded. */
    private static byte[] before(byte[] raw, int offset, int count) {
        String s = new String(raw, offset, count, StandardCharsets.UTF_8).replace("\0", "");
        return reference(s).getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] utf8(byte[] raw) {
        CopyText t = new CopyText().reset();
        t.utf8(raw, 0, raw.length);
        return java.util.Arrays.copyOf(t.bytes(), t.length());
    }

    @Test
    void attributeBytesAreWrittenAsTheDecodedStringWouldBe() {
        byte[][] cases = {
            {},
            "alice".getBytes(StandardCharsets.UTF_8),
            "CORP\\a\tb\nc\rd".getBytes(StandardCharsets.UTF_8),
            {'a', 0, 'b'},
            "ünïcödé ✓ 😀".getBytes(StandardCharsets.UTF_8),
            {(byte) 0xC0, (byte) 0x80}, // overlong U+0000
            {(byte) 0xE0, (byte) 0x80, (byte) 0xAF}, // overlong '/'
            {(byte) 0xED, (byte) 0xA0, (byte) 0x80}, // a surrogate
            {(byte) 0xF4, (byte) 0x90, (byte) 0x80, (byte) 0x80}, // above U+10FFFF
            {(byte) 0xF0, (byte) 0x9F, (byte) 0x98}, // cut short
            {'o', 'k', (byte) 0xFF, 'x'}, // not UTF-8 at all
            {(byte) 0xC3}, // a lone lead byte at the end
        };
        for (byte[] c : cases) {
            assertThat(utf8(c)).as(java.util.HexFormat.of().formatHex(c)).isEqualTo(before(c, 0, c.length));
        }
        SplittableRandom random = new SplittableRandom(5);
        byte[] alphabet = {
            'a',
            'Z',
            '0',
            ' ',
            '\\',
            '\t',
            '\n',
            '\r',
            0,
            (byte) 0x80,
            (byte) 0xBF,
            (byte) 0xC2,
            (byte) 0xC3,
            (byte) 0xE0,
            (byte) 0xED,
            (byte) 0xEF,
            (byte) 0xF0,
            (byte) 0xF4,
            (byte) 0xF5,
            (byte) 0xFF,
            (byte) 0xA9
        };
        for (int i = 0; i < 20_000; i++) {
            byte[] v = new byte[random.nextInt(24)];
            for (int j = 0; j < v.length; j++) {
                v[j] = random.nextInt(3) == 0 ? (byte) random.nextInt(256) : alphabet[random.nextInt(alphabet.length)];
            }
            assertThat(utf8(v)).as(java.util.HexFormat.of().formatHex(v)).isEqualTo(before(v, 0, v.length));
        }
    }

    @Test
    void anAttributeInsideARowKeepsItsSeparatorsAndAbsentIsNull() {
        CopyText t = new CopyText().reset();
        byte[] raw = {'x', 'b', 'o', 'b', (byte) 0xFF, 'y'};
        t.number(1);
        t.utf8(raw, 1, 3); // "bob"
        t.utf8(raw, 3, 2); // "b" and an invalid byte: through the string
        t.utf8(raw, -1, 0);
        t.endRow();
        assertThat(t.text()).isEqualTo("1\tbob\tb\uFFFD\t\\N\n");
    }

    @Test
    void addressesAreDottedQuads() {
        assertThat(one(t -> t.ipv4(0xC0000201L))).isEqualTo("192.0.2.1");
        assertThat(one(t -> t.ipv4(0))).isEqualTo("0.0.0.0");
        assertThat(one(t -> t.ipv4(0xFFFFFFFFL))).isEqualTo("255.255.255.255");
        assertThat(one(t -> t.ipv4(-1))).isEqualTo("\\N");
        assertThat(one(t -> t.number(Long.MIN_VALUE))).isEqualTo(Long.toString(Long.MIN_VALUE));
    }

    @Test
    void ipv6PrefixesAreWrittenAsInetReadsThemAndBadOnesAsNull() {
        byte[] p = {9, 0, 48, 0x20, 0x01, 0x0d, (byte) 0xb8, 0x00, 0x0a};
        assertThat(one(t -> t.ipv6Prefix(p, 1, 8)))
                .as("RFC 3162: reserved, length, the prefix's six bytes")
                .isEqualTo("2001:db8:a:0:0:0:0:0/48");
        byte[] full = new byte[18];
        full[1] = (byte) 128;
        full[2] = (byte) 0xfe;
        full[3] = (byte) 0x80;
        full[17] = 1;
        assertThat(one(t -> t.ipv6Prefix(full, 0, 18))).isEqualTo("fe80:0:0:0:0:0:0:1/128");
        assertThat(one(t -> t.ipv6Prefix(new byte[] {0, 0}, 0, 2))).as("a /0").isEqualTo("0:0:0:0:0:0:0:0/0");
        assertThat(one(t -> t.ipv6Prefix(p, -1, 0))).as("absent").isEqualTo("\\N");
        assertThat(one(t -> t.ipv6Prefix(new byte[] {0, 64, 0x20, 0x01}, 0, 4)))
                .as("a /64 with two bytes: not well formed, NULL rather than a failed batch")
                .isEqualTo("\\N");
        assertThat(one(t -> t.ipv6Prefix(new byte[] {0, (byte) 129}, 0, 2))).isEqualTo("\\N");
        assertThat(one(t -> t.ipv6Prefix(new byte[19], 0, 19)))
                .as("more than 16 bytes")
                .isEqualTo("\\N");
    }

    @Test
    void aHugeBatchDoesNotKeepItsBuffer() {
        CopyText t = new CopyText().reset();
        String big = "x".repeat(1 << 20);
        for (int i = 0; i < 6; i++) {
            t.text(big);
        }
        t.reset();
        t.text("small");
        assertThat(t.text()).isEqualTo("small");
    }

    @Test
    void jsonBytesAreEscapedAsTheirStringIs() {
        SplittableRandom random = new SplittableRandom(71);
        char[] alphabet = {'{', '"', ':', '[', ']', ',', '\\', 'a', '0', ' ', 'é', '€', 'x'};
        for (int i = 0; i < 5_000; i++) {
            char[] chars = new char[random.nextInt(60)];
            for (int j = 0; j < chars.length; j++) {
                chars[j] = alphabet[random.nextInt(alphabet.length)];
            }
            String json = new String(chars);
            byte[] utf8 = json.getBytes(StandardCharsets.UTF_8);
            CopyText bytes = new CopyText().reset();
            bytes.number(1);
            bytes.utf8Text(utf8, utf8.length);
            CopyText text = new CopyText().reset();
            text.number(1);
            text.text(json);
            assertThat(bytes.text()).as(json).isEqualTo(text.text());
        }
    }
}

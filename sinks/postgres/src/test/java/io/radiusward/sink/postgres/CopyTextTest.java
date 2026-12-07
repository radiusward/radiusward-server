/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.postgres;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.Reader;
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
    void theReaderHandsOverEveryCharacterAndResetStartsAgain() throws IOException {
        CopyText t = new CopyText().reset();
        StringBuilder expected = new StringBuilder();
        for (int i = 0; i < 20_000; i++) {
            t.number(i);
            t.text("row-" + i);
            t.endRow();
            expected.append(i).append('\t').append("row-").append(i).append('\n');
        }
        StringBuilder read = new StringBuilder();
        try (Reader r = t.reader()) {
            char[] chunk = new char[333]; // not a divisor of anything: chunks end mid-row
            int n;
            while ((n = r.read(chunk, 0, chunk.length)) > 0) {
                read.append(chunk, 0, n);
            }
        }
        assertThat(read.toString()).isEqualTo(expected.toString());
        assertThat(t.reset().text()).isEmpty();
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
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.postgres;

import java.io.Reader;
import java.util.UUID;

/**
 * Rows in COPY's text format (tab-separated columns, {@code \N} for NULL, backslash escapes, a newline per row),
 * written into one buffer the sink reuses from batch to batch. Numbers, UUIDs and timestamps are written as digits
 * straight into it, a column without a character to escape is copied in one piece, and {@link #reader} hands the
 * buffer to the driver without copying it: a profile of a member exporting 12,000 records/s showed most of its
 * allocation in the strings the previous text building made per column and per batch.
 *
 * <p>Not thread-safe: one per sink, used on the sink's thread.
 */
final class CopyText {

    /** A batch larger than this does not keep its buffer: the next one starts small again. */
    private static final int KEEP_CAPACITY = 4 << 20;

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private StringBuilder out = new StringBuilder(64 * 1024);
    private boolean first = true;

    /** Starts a new batch. */
    CopyText reset() {
        if (out.capacity() > KEEP_CAPACITY) {
            out = new StringBuilder(64 * 1024);
        } else {
            out.setLength(0);
        }
        first = true;
        return this;
    }

    /** Ends a row. */
    void endRow() {
        out.append('\n');
        first = true;
    }

    private StringBuilder next() {
        if (!first) {
            out.append('\t');
        }
        first = false;
        return out;
    }

    /** A text column, escaped; {@code null} is NULL. */
    void text(String value) {
        StringBuilder b = next();
        if (value == null) {
            b.append("\\N");
            return;
        }
        int n = value.length();
        int i = 0;
        while (i < n && !special(value.charAt(i))) {
            i++;
        }
        if (i == n) {
            b.append(value); // the common case: nothing to escape
            return;
        }
        b.append(value, 0, i);
        for (; i < n; i++) {
            char ch = value.charAt(i);
            switch (ch) {
                case '\\' -> b.append("\\\\");
                case '\t' -> b.append("\\t");
                case '\n' -> b.append("\\n");
                case '\r' -> b.append("\\r");
                case '\0' -> {} // PostgreSQL text cannot hold U+0000
                default -> b.append(ch);
            }
        }
    }

    private static boolean special(char ch) {
        return ch == '\\' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\0';
    }

    /** A column known to need no escaping (a constant, hex digits). */
    void raw(String value) {
        next().append(value);
    }

    void number(long value) {
        next().append(value);
    }

    /** A nullable number; {@code null} is NULL. */
    void number(Long value) {
        if (value == null) {
            next().append("\\N");
        } else {
            next().append(value.longValue());
        }
    }

    void number(Integer value) {
        if (value == null) {
            next().append("\\N");
        } else {
            next().append(value.intValue());
        }
    }

    /** A UUID in its canonical form, as {@link UUID#toString()} writes it. */
    void uuid(UUID value) {
        StringBuilder b = next();
        if (value == null) {
            b.append("\\N");
            return;
        }
        long msb = value.getMostSignificantBits();
        long lsb = value.getLeastSignificantBits();
        hex(b, msb >>> 32, 8);
        b.append('-');
        hex(b, msb >>> 16, 4);
        b.append('-');
        hex(b, msb, 4);
        b.append('-');
        hex(b, lsb >>> 48, 4);
        b.append('-');
        hex(b, lsb, 12);
    }

    private static void hex(StringBuilder b, long value, int digits) {
        for (int shift = (digits - 1) * 4; shift >= 0; shift -= 4) {
            b.append(HEX[(int) (value >>> shift) & 0xF]);
        }
    }

    /** A UTC timestamp with milliseconds, {@code 2026-12-07T09:30:00.123Z}, which {@code timestamptz} reads. */
    void timestampMillis(long epochMillis) {
        timestamp(next(), Math.floorDiv(epochMillis, 1000L), (int) Math.floorMod(epochMillis, 1000L), true);
    }

    /** A nullable UTC timestamp in whole milliseconds; {@code null} is NULL. */
    void timestampMillis(Long epochMillis) {
        if (epochMillis == null) {
            next().append("\\N");
        } else {
            timestampMillis(epochMillis.longValue());
        }
    }

    /** A nullable UTC timestamp in whole seconds, {@code 2026-12-07T09:30:00Z}; {@code null} is NULL. */
    void timestampSeconds(Long epochSeconds) {
        if (epochSeconds == null) {
            next().append("\\N");
        } else {
            timestamp(next(), epochSeconds, 0, false);
        }
    }

    /** The UTC day of a timestamp, {@code 2026-12-07}. */
    void day(long epochMillis) {
        date(next(), Math.floorDiv(Math.floorDiv(epochMillis, 1000L), 86_400L));
    }

    private static void timestamp(StringBuilder b, long epochSeconds, int millis, boolean withMillis) {
        long days = Math.floorDiv(epochSeconds, 86_400L);
        int secondOfDay = (int) Math.floorMod(epochSeconds, 86_400L);
        date(b, days);
        b.append('T');
        two(b, secondOfDay / 3600);
        b.append(':');
        two(b, secondOfDay / 60 % 60);
        b.append(':');
        two(b, secondOfDay % 60);
        if (withMillis) {
            b.append('.');
            b.append((char) ('0' + millis / 100));
            b.append((char) ('0' + millis / 10 % 10));
            b.append((char) ('0' + millis % 10));
        }
        b.append('Z');
    }

    /** The proleptic Gregorian date of a day since 1970-01-01 (H. Hinnant's civil_from_days). */
    private static void date(StringBuilder b, long epochDay) {
        long z = epochDay + 719_468;
        long era = Math.floorDiv(z, 146_097L);
        long doe = z - era * 146_097; // [0, 146096]
        long yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
        long doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        long mp = (5 * doy + 2) / 153; // [0, 11]
        int day = (int) (doy - (153 * mp + 2) / 5 + 1);
        int month = (int) (mp < 10 ? mp + 3 : mp - 9);
        long year = yoe + era * 400 + (month <= 2 ? 1 : 0);
        // as LocalDate writes it: at least four digits, a sign before years outside 0..9999
        if (year > 9999) {
            b.append('+').append(year);
        } else {
            if (year < 0) {
                b.append('-');
                year = -year;
            }
            if (year > 9999) {
                b.append(year);
            } else {
                b.append((char) ('0' + year / 1000));
                b.append((char) ('0' + year / 100 % 10));
                b.append((char) ('0' + year / 10 % 10));
                b.append((char) ('0' + year % 10));
            }
        }
        b.append('-');
        two(b, month);
        b.append('-');
        two(b, day);
    }

    private static void two(StringBuilder b, int value) {
        b.append((char) ('0' + value / 10));
        b.append((char) ('0' + value % 10));
    }

    /** The text so far, for tests. */
    String text() {
        return out.toString();
    }

    /** The rows written since {@link #reset}, read without copying them. */
    Reader reader() {
        StringBuilder source = out;
        return new Reader() {
            private int at;

            @Override
            public int read(char[] buffer, int offset, int length) {
                int left = source.length() - at;
                if (left <= 0) {
                    return -1;
                }
                int n = Math.min(length, left);
                source.getChars(at, at + n, buffer, offset);
                at += n;
                return n;
            }

            @Override
            public void close() {
                // nothing held
            }
        };
    }
}

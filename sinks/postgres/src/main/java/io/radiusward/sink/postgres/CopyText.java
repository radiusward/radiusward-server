/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.postgres;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

/**
 * Rows in COPY's text format (tab-separated columns, {@code \N} for NULL, backslash escapes, a newline per row), as
 * the UTF-8 bytes the driver sends (it talks UTF-8 to the server), written into one buffer the sink reuses from batch to
 * batch (ADR 0071). Numbers, UUIDs, addresses and timestamps are written as digits straight into it; a text attribute
 * is copied straight from the raw attribute bytes when they are valid UTF-8 ({@link #utf8}), escaped on the way, and
 * goes through a {@code String} only when they are not, so the bytes are those the decoded string would encode to.
 *
 * <p>Not thread-safe: one per sink, used on the sink's thread.
 */
final class CopyText {

    /** A batch larger than this does not keep its buffer: the next one starts small again. */
    private static final int KEEP_CAPACITY = 4 << 20;

    private static final int INITIAL = 64 * 1024;
    private static final byte[] HEX = "0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NULL = {'\\', 'N'};

    private byte[] buf = new byte[INITIAL];
    private int length;
    private boolean first = true;

    /** Starts a new batch. */
    CopyText reset() {
        if (buf.length > KEEP_CAPACITY) {
            buf = new byte[INITIAL];
        }
        length = 0;
        first = true;
        return this;
    }

    /** The bytes written since {@link #reset}: {@code bytes()[0 .. length())}. */
    byte[] bytes() {
        return buf;
    }

    int length() {
        return length;
    }

    /** The rows as text, for tests. */
    String text() {
        return new String(buf, 0, length, StandardCharsets.UTF_8);
    }

    /** Ends a row. */
    void endRow() {
        put((byte) '\n');
        first = true;
    }

    private void next() {
        if (!first) {
            put((byte) '\t');
        }
        first = false;
    }

    private void room(int more) {
        if (length + more > buf.length) {
            buf = java.util.Arrays.copyOf(buf, Math.max(buf.length * 2, length + more));
        }
    }

    private void put(byte b) {
        room(1);
        buf[length++] = b;
    }

    private void nul() {
        room(2);
        buf[length++] = NULL[0];
        buf[length++] = NULL[1];
    }

    /** A text column, escaped; {@code null} is NULL. */
    void text(String value) {
        next();
        if (value == null) {
            nul();
            return;
        }
        int n = value.length();
        room(n);
        for (int i = 0; i < n; i++) {
            char ch = value.charAt(i);
            if (ch >= 0x80) {
                // the rest as UTF-8; COPY's special characters are all ASCII, so escaping the bytes is the same
                escaped(value.substring(i).getBytes(StandardCharsets.UTF_8));
                return;
            }
            ascii(ch);
        }
    }

    private void ascii(int ch) {
        switch (ch) {
            case '\\' -> two('\\', '\\');
            case '\t' -> two('\\', 't');
            case '\n' -> two('\\', 'n');
            case '\r' -> two('\\', 'r');
            case 0 -> {} // PostgreSQL text cannot hold U+0000
            default -> put((byte) ch);
        }
    }

    private void two(char a, char b) {
        room(2);
        buf[length++] = (byte) a;
        buf[length++] = (byte) b;
    }

    private void escaped(byte[] utf8) {
        room(utf8.length);
        for (byte b : utf8) {
            if (b >= 0) {
                ascii(b);
            } else {
                put(b);
            }
        }
    }

    /**
     * A text attribute from its raw bytes ({@code offset} -1: absent, NULL): copied as they are when they are valid
     * UTF-8, with COPY's escapes and U+0000 left out; otherwise decoded as Java does (U+FFFD for each malformed
     * sequence) and written like {@link #text}. Either way the bytes are those of the string the decoding gives.
     */
    void utf8(byte[] source, int offset, int count) {
        if (offset < 0) {
            next();
            nul();
            return;
        }
        int start = length;
        boolean wasFirst = first;
        next();
        room(count);
        int end = offset + count;
        int i = offset;
        while (i < end) {
            int b = source[i] & 0xFF;
            if (b < 0x80) {
                ascii(b);
                i++;
                continue;
            }
            int n = sequence(source, i, end);
            if (n == 0) {
                length = start; // not valid UTF-8: as the decoded string, like every other text
                first = wasFirst;
                text(new String(source, offset, count, StandardCharsets.UTF_8));
                return;
            }
            room(n);
            System.arraycopy(source, i, buf, length, n);
            length += n;
            i += n;
        }
    }

    /**
     * The length of the well-formed UTF-8 sequence of more than one byte at {@code at} (RFC 3629, as the JDK decodes:
     * no overlong forms, no surrogates, nothing above U+10FFFF), 0 if it is not one.
     */
    private static int sequence(byte[] s, int at, int end) {
        int b0 = s[at] & 0xFF;
        if (b0 >= 0xC2 && b0 <= 0xDF) {
            return at + 1 < end && cont(s[at + 1]) ? 2 : 0;
        }
        if (b0 >= 0xE0 && b0 <= 0xEF) {
            if (at + 2 >= end) {
                return 0;
            }
            int b1 = s[at + 1] & 0xFF;
            boolean second = b0 == 0xE0 ? b1 >= 0xA0 && b1 <= 0xBF : b0 == 0xED ? b1 >= 0x80 && b1 <= 0x9F : cont(b1);
            return second && cont(s[at + 2]) ? 3 : 0;
        }
        if (b0 >= 0xF0 && b0 <= 0xF4) {
            if (at + 3 >= end) {
                return 0;
            }
            int b1 = s[at + 1] & 0xFF;
            boolean second = b0 == 0xF0 ? b1 >= 0x90 && b1 <= 0xBF : b0 == 0xF4 ? b1 >= 0x80 && b1 <= 0x8F : cont(b1);
            return second && cont(s[at + 2]) && cont(s[at + 3]) ? 4 : 0;
        }
        return 0;
    }

    private static boolean cont(int b) {
        return (b & 0xC0) == 0x80;
    }

    private static boolean cont(byte b) {
        return (b & 0xC0) == 0x80;
    }

    /**
     * A column of UTF-8 bytes already well-formed (JSON from {@link io.radiusward.export.JsonBytes}), with COPY's
     * escapes: the bytes {@link #text} writes for the same text as a string.
     */
    void utf8Text(byte[] utf8, int count) {
        next();
        room(count);
        for (int i = 0; i < count; i++) {
            byte b = utf8[i];
            if (b >= 0) {
                ascii(b);
            } else {
                put(b);
            }
        }
    }

    /** A column known to need no escaping (a constant, hex digits); ASCII. */
    void raw(String ascii) {
        next();
        int n = ascii.length();
        room(n);
        for (int i = 0; i < n; i++) {
            buf[length++] = (byte) ascii.charAt(i);
        }
    }

    void number(long value) {
        next();
        digits(value);
    }

    /** A nullable number; {@code null} is NULL. */
    void number(Long value) {
        if (value == null) {
            next();
            nul();
        } else {
            number(value.longValue());
        }
    }

    void number(Integer value) {
        if (value == null) {
            next();
            nul();
        } else {
            number(value.longValue());
        }
    }

    private void digits(long value) {
        if (value == Long.MIN_VALUE) {
            for (byte b : Long.toString(value).getBytes(StandardCharsets.US_ASCII)) {
                put(b);
            }
            return;
        }
        room(20);
        if (value < 0) {
            buf[length++] = '-';
            value = -value;
        }
        int start = length;
        do {
            buf[length++] = (byte) ('0' + value % 10);
            value /= 10;
        } while (value > 0);
        for (int a = start, b = length - 1; a < b; a++, b--) {
            byte t = buf[a];
            buf[a] = buf[b];
            buf[b] = t;
        }
    }

    /** An IPv4 address as a dotted quad, from its unsigned 32-bit value; -1 is NULL. */
    void ipv4(long address) {
        next();
        if (address < 0) {
            nul();
            return;
        }
        digits((address >> 24) & 0xFF);
        put((byte) '.');
        digits((address >> 16) & 0xFF);
        put((byte) '.');
        digits((address >> 8) & 0xFF);
        put((byte) '.');
        digits(address & 0xFF);
    }

    /** A UUID in its canonical form, as {@link UUID#toString()} writes it. */
    void uuid(UUID value) {
        next();
        if (value == null) {
            nul();
            return;
        }
        room(36);
        long msb = value.getMostSignificantBits();
        long lsb = value.getLeastSignificantBits();
        hex(msb >>> 32, 8);
        buf[length++] = '-';
        hex(msb >>> 16, 4);
        buf[length++] = '-';
        hex(msb, 4);
        buf[length++] = '-';
        hex(lsb >>> 48, 4);
        buf[length++] = '-';
        hex(lsb, 12);
    }

    private void hex(long value, int count) {
        for (int shift = (count - 1) * 4; shift >= 0; shift -= 4) {
            buf[length++] = HEX[(int) (value >>> shift) & 0xF];
        }
    }

    /** A UTC timestamp with milliseconds, {@code 2026-12-07T09:30:00.123Z}, which {@code timestamptz} reads. */
    void timestampMillis(long epochMillis) {
        next();
        timestamp(Math.floorDiv(epochMillis, 1000L), (int) Math.floorMod(epochMillis, 1000L), true);
    }

    /** A nullable UTC timestamp in whole milliseconds; {@code null} is NULL. */
    void timestampMillis(Long epochMillis) {
        if (epochMillis == null) {
            next();
            nul();
        } else {
            timestampMillis(epochMillis.longValue());
        }
    }

    /** A nullable UTC timestamp in whole seconds, {@code 2026-12-07T09:30:00Z}; {@code null} is NULL. */
    void timestampSeconds(Long epochSeconds) {
        next();
        if (epochSeconds == null) {
            nul();
        } else {
            timestamp(epochSeconds, 0, false);
        }
    }

    /** The UTC day of a timestamp, {@code 2026-12-07}. */
    void day(long epochMillis) {
        next();
        date(Math.floorDiv(Math.floorDiv(epochMillis, 1000L), 86_400L));
    }

    private void timestamp(long epochSeconds, int millis, boolean withMillis) {
        long days = Math.floorDiv(epochSeconds, 86_400L);
        int secondOfDay = (int) Math.floorMod(epochSeconds, 86_400L);
        date(days);
        room(14);
        buf[length++] = 'T';
        two(secondOfDay / 3600);
        buf[length++] = ':';
        two(secondOfDay / 60 % 60);
        buf[length++] = ':';
        two(secondOfDay % 60);
        if (withMillis) {
            buf[length++] = '.';
            buf[length++] = (byte) ('0' + millis / 100);
            buf[length++] = (byte) ('0' + millis / 10 % 10);
            buf[length++] = (byte) ('0' + millis % 10);
        }
        buf[length++] = 'Z';
    }

    /** The proleptic Gregorian date of a day since 1970-01-01 (H. Hinnant's civil_from_days), as LocalDate writes it. */
    private void date(long epochDay) {
        long z = epochDay + 719_468;
        long era = Math.floorDiv(z, 146_097L);
        long doe = z - era * 146_097; // [0, 146096]
        long yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
        long doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
        long mp = (5 * doy + 2) / 153; // [0, 11]
        int day = (int) (doy - (153 * mp + 2) / 5 + 1);
        int month = (int) (mp < 10 ? mp + 3 : mp - 9);
        long year = yoe + era * 400 + (month <= 2 ? 1 : 0);
        room(16);
        // at least four digits, a sign before years outside 0..9999
        if (year > 9999) {
            buf[length++] = '+';
            digits(year);
        } else {
            if (year < 0) {
                buf[length++] = '-';
                year = -year;
            }
            if (year > 9999) {
                digits(year);
            } else {
                buf[length++] = (byte) ('0' + year / 1000);
                buf[length++] = (byte) ('0' + year / 100 % 10);
                buf[length++] = (byte) ('0' + year / 10 % 10);
                buf[length++] = (byte) ('0' + year % 10);
            }
        }
        room(6);
        buf[length++] = '-';
        two(month);
        buf[length++] = '-';
        two(day);
    }

    private void two(int value) {
        buf[length++] = (byte) ('0' + value / 10);
        buf[length++] = (byte) ('0' + value % 10);
    }
}

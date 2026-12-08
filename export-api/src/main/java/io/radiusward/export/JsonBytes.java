/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * JSON as UTF-8 bytes in one buffer a sink reuses (ADR 0071 X4): {@link Attributes#writeJson} and the {@link ExportJson}
 * records write into it, the sink hands {@code bytes()[0 .. length())} on, then {@link #reset()}. The bytes are those
 * of the strings {@link Attributes#json} and {@link ExportJson} give, encoded as UTF-8.
 *
 * <p>Not thread-safe: one per sink thread.
 */
public final class JsonBytes {

    /** A buffer larger than this after a reset starts small again: one huge batch does not keep its memory. */
    private static final int KEEP_CAPACITY = 4 << 20;

    private static final int INITIAL = 4096;
    private static final byte[] HEX = "0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NULL = {'n', 'u', 'l', 'l'};

    private byte[] buf = new byte[INITIAL];
    private int length;

    /** Starts again at length 0. */
    public JsonBytes reset() {
        if (buf.length > KEEP_CAPACITY) {
            buf = new byte[INITIAL];
        }
        length = 0;
        return this;
    }

    /** The bytes written since {@link #reset}: {@code bytes()[0 .. length())}. */
    public byte[] bytes() {
        return buf;
    }

    public int length() {
        return length;
    }

    /** Ends a record of JSON Lines (the file sink's). */
    public JsonBytes newline() {
        put((byte) '\n');
        return this;
    }

    /** What was written, as a string; allocates (for the string APIs and tests). */
    @Override
    public String toString() {
        return new String(buf, 0, length, StandardCharsets.UTF_8);
    }

    /** What was written, as a new array of its length (e.g. a Kafka record's value). */
    public byte[] toByteArray() {
        return Arrays.copyOf(buf, length);
    }

    void room(int more) {
        if (length + more > buf.length) {
            buf = Arrays.copyOf(buf, Math.max(buf.length * 2, length + more));
        }
    }

    void put(byte b) {
        room(1);
        buf[length++] = b;
    }

    void put(char ascii) {
        put((byte) ascii);
    }

    /** {@code b[offset .. offset + count)} as they are. */
    void put(byte[] b, int offset, int count) {
        room(count);
        System.arraycopy(b, offset, buf, length, count);
        length += count;
    }

    void put(byte[] b) {
        put(b, 0, b.length);
    }

    /** ASCII text as it is: names and punctuation this package writes. */
    void ascii(String s) {
        int n = s.length();
        room(n);
        for (int i = 0; i < n; i++) {
            buf[length++] = (byte) s.charAt(i);
        }
    }

    void nul() {
        put(NULL);
    }

    /** A signed number in decimal, as {@link Long#toString(long)} writes it. */
    void number(long value) {
        if (value == Long.MIN_VALUE) {
            ascii(Long.toString(value));
            return;
        }
        room(20);
        if (value < 0) {
            buf[length++] = '-';
            value = -value;
        }
        digits(value);
    }

    /** An unsigned 64-bit number in decimal, as {@link Long#toUnsignedString(long)} writes it. */
    void unsigned(long value) {
        if (value >= 0) {
            room(20);
            digits(value);
            return;
        }
        long quotient = Long.divideUnsigned(value, 10);
        long last = Long.remainderUnsigned(value, 10);
        room(20);
        digits(quotient);
        buf[length++] = (byte) ('0' + last);
    }

    private void digits(long value) {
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

    /**
     * {@code s} as a JSON string, exactly as {@link Json#quote} writes it and UTF-8 encodes it: quotes, backslashes and
     * control characters escaped, a surrogate without its pair as {@code ?} (what {@code getBytes(UTF_8)} gives).
     */
    void quoted(String s) {
        put('"');
        int n = s.length();
        for (int i = 0; i < n; i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> ascii("\\\"");
                case '\\' -> ascii("\\\\");
                case '\n' -> ascii("\\n");
                case '\r' -> ascii("\\r");
                case '\t' -> ascii("\\t");
                default -> {
                    if (c < 0x20) {
                        room(6);
                        buf[length++] = '\\';
                        buf[length++] = 'u';
                        buf[length++] = '0';
                        buf[length++] = '0';
                        buf[length++] = HEX[c >> 4];
                        buf[length++] = HEX[c & 0xF];
                    } else if (c < 0x80) {
                        put((byte) c);
                    } else if (c < 0x800) {
                        room(2);
                        buf[length++] = (byte) (0xC0 | (c >> 6));
                        buf[length++] = (byte) (0x80 | (c & 0x3F));
                    } else if (Character.isSurrogate(c)) {
                        if (Character.isHighSurrogate(c) && i + 1 < n && Character.isLowSurrogate(s.charAt(i + 1))) {
                            int cp = Character.toCodePoint(c, s.charAt(++i));
                            room(4);
                            buf[length++] = (byte) (0xF0 | (cp >> 18));
                            buf[length++] = (byte) (0x80 | ((cp >> 12) & 0x3F));
                            buf[length++] = (byte) (0x80 | ((cp >> 6) & 0x3F));
                            buf[length++] = (byte) (0x80 | (cp & 0x3F));
                        } else {
                            put((byte) '?');
                        }
                    } else {
                        room(3);
                        buf[length++] = (byte) (0xE0 | (c >> 12));
                        buf[length++] = (byte) (0x80 | ((c >> 6) & 0x3F));
                        buf[length++] = (byte) (0x80 | (c & 0x3F));
                    }
                }
            }
        }
        put('"');
    }
}

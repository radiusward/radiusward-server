/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

/**
 * JSON as UTF-8 bytes in one buffer a sink reuses (ADR 0071 X4): {@link Attributes#writeJson} and the {@link ExportJson}
 * records write into it, the sink hands {@code bytes()[0 .. length())} on, then {@link #reset()}. The bytes are those
 * of the strings {@link Attributes#json} and {@link ExportJson} give, encoded as UTF-8.
 *
 * <p>Not thread-safe: one per sink thread.
 */
public final class JsonBytes extends ByteText {

    private static final byte[] NULL = {'n', 'u', 'l', 'l'};

    public JsonBytes() {
        super(4096);
    }

    /** Starts again at length 0. */
    public JsonBytes reset() {
        clear();
        return this;
    }

    /** Ends a record of JSON Lines (the file sink's). */
    public JsonBytes newline() {
        put((byte) '\n');
        return this;
    }

    void put(char ascii) {
        put((byte) ascii);
    }

    void put(byte[] b) {
        put(b, 0, b.length);
    }

    void nul() {
        put(NULL);
    }

    /** A signed number in decimal, as {@link Long#toString(long)} writes it. */
    void number(long value) {
        digits(value);
    }

    /** An unsigned 64-bit number in decimal, as {@link Long#toUnsignedString(long)} writes it. */
    void unsigned(long value) {
        if (value >= 0) {
            digits(value);
            return;
        }
        digits(Long.divideUnsigned(value, 10));
        put((byte) ('0' + Long.remainderUnsigned(value, 10)));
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
                        ascii("\\u00");
                        hex(c, 2);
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

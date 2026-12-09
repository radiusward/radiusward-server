/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Text as bytes in one growing buffer that a sink reuses from batch to batch (ADR 0071): what {@link JsonBytes} and the
 * PostgreSQL sink's COPY rows have in common. Numbers, hex and UUIDs are written as digits straight into it, without a
 * {@code String} on the way. A buffer grown beyond 4 MiB is let go at {@link #clear()}, so one huge batch does not keep
 * its memory.
 *
 * <p>Not thread-safe: one per sink thread.
 */
public abstract class ByteText {

    private static final int KEEP_CAPACITY = 4 << 20;
    private static final byte[] HEX = "0123456789abcdef".getBytes(StandardCharsets.US_ASCII);

    private final int initial;
    /** The bytes; {@code buf[0 .. length)} written. */
    protected byte[] buf;

    protected int length;

    protected ByteText(int initial) {
        this.initial = initial;
        this.buf = new byte[initial];
    }

    /** The bytes written so far: {@code bytes()[0 .. length())}. */
    public byte[] bytes() {
        return buf;
    }

    public int length() {
        return length;
    }

    /** What was written, as a new array of its length. */
    public byte[] toByteArray() {
        return Arrays.copyOf(buf, length);
    }

    /** What was written, as text; allocates (for the string APIs and tests). */
    @Override
    public String toString() {
        return new String(buf, 0, length, StandardCharsets.UTF_8);
    }

    /** Starts again at length 0, with a small buffer again if this one grew beyond 4 MiB. */
    protected final void clear() {
        if (buf.length > KEEP_CAPACITY) {
            buf = new byte[initial];
        }
        length = 0;
    }

    /** Room for {@code more} bytes: the buffer at least doubles when it grows. */
    protected final void room(int more) {
        if (length + more > buf.length) {
            buf = Arrays.copyOf(buf, Math.max(buf.length * 2, length + more));
        }
    }

    protected final void put(byte b) {
        room(1);
        buf[length++] = b;
    }

    /** {@code b[offset .. offset + count)} as they are. */
    protected final void put(byte[] b, int offset, int count) {
        room(count);
        System.arraycopy(b, offset, buf, length, count);
        length += count;
    }

    /** ASCII text as it is: names, punctuation, constants. */
    protected final void ascii(String s) {
        int n = s.length();
        room(n);
        for (int i = 0; i < n; i++) {
            buf[length++] = (byte) s.charAt(i);
        }
    }

    /** A signed number in decimal, as {@link Long#toString(long)} writes it. */
    protected final void digits(long value) {
        if (value == Long.MIN_VALUE) {
            ascii(Long.toString(value));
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

    /** The low {@code count} hex digits of {@code value}, lower case. */
    protected final void hex(long value, int count) {
        room(count);
        for (int shift = (count - 1) * 4; shift >= 0; shift -= 4) {
            buf[length++] = HEX[(int) (value >>> shift) & 0xF];
        }
    }

    /** A UUID in its canonical form, as {@link java.util.UUID#toString()} writes it. */
    protected final void uuid(long msb, long lsb) {
        room(36);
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
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.auth;

/**
 * MD4 (RFC 1320), which the JDK does not offer to applications. Used only where a protocol fixes it: the NT password
 * hash of MS-CHAP and its hash. Never for anything new.
 */
public final class Md4 {

    /** Bytes of a digest. */
    public static final int LENGTH = 16;

    private static final int[] ROUND_1 = {0, 4, 8, 12};
    private static final int[] ROUND_2 = {0, 1, 2, 3};
    private static final int[] ROUND_3 = {0, 2, 1, 3};

    private Md4() {}

    public static byte[] digest(byte[] message) {
        byte[] out = new byte[LENGTH];
        digest(message, 0, message.length, out, 0, new int[16]);
        return out;
    }

    /**
     * The digest of {@code message[offset .. offset + length)} into {@code out[outOffset .. outOffset + 16)}, with
     * {@code words} (16 ints) as working space: nothing allocated, for a caller that reuses both.
     */
    public static void digest(byte[] message, int offset, int length, byte[] out, int outOffset, int[] words) {
        long bitLength = (long) length * 8;
        int padded = ((length + 8) / 64 + 1) * 64; // the 0x80, zeros, then the bit length in the last 8 bytes
        int[] x = words;
        int a = 0x67452301;
        int b = 0xefcdab89;
        int c = 0x98badcfe;
        int d = 0x10325476;
        for (int block = 0; block < padded; block += 64) {
            for (int i = 0; i < 16; i++) {
                int o = block + i * 4;
                x[i] = (paddedByte(message, offset, length, padded, bitLength, o) & 0xFF)
                        | (paddedByte(message, offset, length, padded, bitLength, o + 1) & 0xFF) << 8
                        | (paddedByte(message, offset, length, padded, bitLength, o + 2) & 0xFF) << 16
                        | (paddedByte(message, offset, length, padded, bitLength, o + 3) & 0xFF) << 24;
            }
            int aa = a;
            int bb = b;
            int cc = c;
            int dd = d;
            for (int i : ROUND_1) { // round 1: F, shifts 3 7 11 19
                a = Integer.rotateLeft(a + ((b & c) | (~b & d)) + x[i], 3);
                d = Integer.rotateLeft(d + ((a & b) | (~a & c)) + x[i + 1], 7);
                c = Integer.rotateLeft(c + ((d & a) | (~d & b)) + x[i + 2], 11);
                b = Integer.rotateLeft(b + ((c & d) | (~c & a)) + x[i + 3], 19);
            }
            for (int i : ROUND_2) { // round 2: G, shifts 3 5 9 13
                a = Integer.rotateLeft(a + ((b & c) | (b & d) | (c & d)) + x[i] + 0x5a827999, 3);
                d = Integer.rotateLeft(d + ((a & b) | (a & c) | (b & c)) + x[i + 4] + 0x5a827999, 5);
                c = Integer.rotateLeft(c + ((d & a) | (d & b) | (a & b)) + x[i + 8] + 0x5a827999, 9);
                b = Integer.rotateLeft(b + ((c & d) | (c & a) | (d & a)) + x[i + 12] + 0x5a827999, 13);
            }
            for (int i : ROUND_3) { // round 3: H, shifts 3 9 11 15
                a = Integer.rotateLeft(a + (b ^ c ^ d) + x[i] + 0x6ed9eba1, 3);
                d = Integer.rotateLeft(d + (a ^ b ^ c) + x[i + 8] + 0x6ed9eba1, 9);
                c = Integer.rotateLeft(c + (d ^ a ^ b) + x[i + 4] + 0x6ed9eba1, 11);
                b = Integer.rotateLeft(b + (c ^ d ^ a) + x[i + 12] + 0x6ed9eba1, 15);
            }
            a += aa;
            b += bb;
            c += cc;
            d += dd;
        }
        littleEndian(a, out, outOffset);
        littleEndian(b, out, outOffset + 4);
        littleEndian(c, out, outOffset + 8);
        littleEndian(d, out, outOffset + 12);
    }

    /** Byte {@code i} of the padded message, without making it: the message, 0x80, zeros, the bit length. */
    private static byte paddedByte(byte[] message, int offset, int length, int padded, long bitLength, int i) {
        if (i < length) {
            return message[offset + i];
        }
        if (i == length) {
            return (byte) 0x80;
        }
        int fromEnd = i - (padded - 8);
        return fromEnd >= 0 ? (byte) (bitLength >>> (8 * fromEnd)) : 0;
    }

    private static void littleEndian(int v, byte[] out, int at) {
        out[at] = (byte) v;
        out[at + 1] = (byte) (v >>> 8);
        out[at + 2] = (byte) (v >>> 16);
        out[at + 3] = (byte) (v >>> 24);
    }
}

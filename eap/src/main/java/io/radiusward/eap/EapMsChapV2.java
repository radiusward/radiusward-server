/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.eap;

import java.util.Arrays;

/**
 * The Response of EAP-MSCHAPv2 (draft-kamath-pppext-eap-mschapv2), as the peer builds it and the server reads it, from
 * its OpCode on: OpCode 2, MS-CHAPv2-ID, MS-Length (2 bytes), Value-Size 49, the 16-byte peer challenge, 8 reserved
 * bytes, the 24-byte NT response, Flags, and the user name.
 */
public final class EapMsChapV2 {

    public static final int OP_CHALLENGE = 1;
    public static final int OP_RESPONSE = 2;
    public static final int OP_SUCCESS = 3;
    public static final int OP_FAILURE = 4;

    /** Value-Size of a Response: peer challenge, reserved, NT response, flags. */
    private static final int VALUE_SIZE = 49;
    /** OpCode, ID, MS-Length, Value-Size. */
    private static final int HEADER = 5;

    private EapMsChapV2() {}

    /** A Response as read: the peer's MS-CHAPv2-ID, challenge, NT response and user name. */
    public record Response(int id, byte[] peerChallenge, byte[] ntResponse, byte[] name) {

        @Override
        public boolean equals(Object o) {
            return o instanceof Response r
                    && id == r.id
                    && Arrays.equals(peerChallenge, r.peerChallenge)
                    && Arrays.equals(ntResponse, r.ntResponse)
                    && Arrays.equals(name, r.name);
        }

        @Override
        public int hashCode() {
            return 31 * (31 * (31 * id + Arrays.hashCode(peerChallenge)) + Arrays.hashCode(ntResponse))
                    + Arrays.hashCode(name);
        }

        /** Without the challenge and the response, which belong in no log. */
        @Override
        public String toString() {
            return "Response[id=" + id + ", name=" + name.length + " bytes]";
        }
    }

    /** The Response from its OpCode on. */
    public static byte[] response(int id, byte[] peerChallenge, byte[] ntResponse, byte[] name) {
        int msLength = 4 + 1 + VALUE_SIZE + name.length;
        byte[] out = new byte[msLength];
        out[0] = OP_RESPONSE;
        out[1] = (byte) id;
        out[2] = (byte) (msLength >>> 8);
        out[3] = (byte) msLength;
        out[4] = VALUE_SIZE;
        System.arraycopy(peerChallenge, 0, out, HEADER, 16);
        System.arraycopy(ntResponse, 0, out, HEADER + 24, 24);
        System.arraycopy(name, 0, out, HEADER + VALUE_SIZE, name.length);
        return out;
    }

    /** The Response at {@code data[at]} (its OpCode), or {@code null} if it is none or too short. */
    public static Response parse(byte[] data, int at) {
        if (data.length - at < HEADER + VALUE_SIZE || data[at] != OP_RESPONSE || (data[at + 4] & 0xFF) != VALUE_SIZE) {
            return null;
        }
        int value = at + HEADER;
        return new Response(
                data[at + 1] & 0xFF,
                Arrays.copyOfRange(data, value, value + 16),
                Arrays.copyOfRange(data, value + 24, value + 48),
                Arrays.copyOfRange(data, value + VALUE_SIZE, data.length));
    }
}

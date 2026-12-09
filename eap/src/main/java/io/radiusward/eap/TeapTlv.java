/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.eap;

/** TEAP's TLVs (RFC 7170 §4.2): their types, the Mandatory bit, the Result values, and the encoding. */
public final class TeapTlv {

    public static final int VERSION = 1;
    public static final int AUTHORITY_ID = 1;
    public static final int IDENTITY_TYPE = 2;
    public static final int RESULT = 3;
    public static final int NAK = 4;
    public static final int ERROR = 5;
    public static final int EAP_PAYLOAD = 9;
    public static final int INTERMEDIATE_RESULT = 10;
    public static final int CRYPTO_BINDING = 12;
    public static final int BASIC_PASSWORD_AUTH_REQ = 13;
    public static final int BASIC_PASSWORD_AUTH_RESP = 14;
    /** The M bit of the type: the receiver must understand the TLV. */
    public static final int MANDATORY = 0x8000;

    public static final int SUCCESS = 1;
    public static final int FAILURE = 2;
    /** The Crypto-Binding TLV: type and length, reserved, version, received version, sub-type, nonce, two MACs. */
    public static final int BINDING_LENGTH = 4 + 4 + 32 + 20 + 20;
    /** Where the MSK Compound MAC starts in the Crypto-Binding TLV. */
    public static final int MSK_MAC_AT = 4 + 4 + 32 + 20;

    private TeapTlv() {}

    /** A TLV: the type (with the M bit if mandatory), the value's length, the value. */
    public static byte[] encode(int type, byte[] value) {
        byte[] t = new byte[4 + value.length];
        t[0] = (byte) (type >>> 8);
        t[1] = (byte) type;
        t[2] = (byte) (value.length >>> 8);
        t[3] = (byte) value.length;
        System.arraycopy(value, 0, t, 4, value.length);
        return t;
    }

    /**
     * One TLV of PEAP's or TEAP's Type-Length-Value list (MS-PEAP §2.2.8, RFC 7170 §4.2).
     *
     * @param raw the type field as sent, the Mandatory bit included
     * @param type the type without the Mandatory and Reserved bits
     * @param value its value
     * @param whole the TLV with its header (a crypto-binding is checked over it)
     */
    public record Tlv(int raw, int type, byte[] value, byte[] whole) {

        public boolean mandatory() {
            return (raw & MANDATORY) != 0;
        }

        /** The same TLV: {@code whole} holds the header and the value. */
        @Override
        public boolean equals(Object o) {
            return o instanceof Tlv t && java.util.Arrays.equals(whole, t.whole);
        }

        @Override
        public int hashCode() {
            return java.util.Arrays.hashCode(whole);
        }

        @Override
        public String toString() {
            return "Tlv[type=" + type + (mandatory() ? ", mandatory" : "") + ", " + value.length + " bytes]";
        }
    }

    /**
     * The TLVs of {@code data} in order, or {@code null} when the last one is cut off: a TLV whose length runs past the
     * data, or a header of fewer than four bytes, is refused, never padded.
     */
    public static java.util.List<Tlv> parse(byte[] data) {
        java.util.List<Tlv> tlvs = new java.util.ArrayList<>();
        int at = 0;
        while (at < data.length) {
            if (at + 4 > data.length) {
                return null;
            }
            int raw = ((data[at] & 0xFF) << 8) | (data[at + 1] & 0xFF);
            int length = ((data[at + 2] & 0xFF) << 8) | (data[at + 3] & 0xFF);
            if (at + 4 + length > data.length) {
                return null;
            }
            tlvs.add(new Tlv(
                    raw,
                    raw & 0x3FFF,
                    java.util.Arrays.copyOfRange(data, at + 4, at + 4 + length),
                    java.util.Arrays.copyOfRange(data, at, at + 4 + length)));
            at += 4 + length;
        }
        return tlvs;
    }
}

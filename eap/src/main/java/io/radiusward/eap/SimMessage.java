/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.eap;

import java.io.ByteArrayOutputStream;
import java.util.Arrays;
import org.agrona.collections.Int2ObjectHashMap;

/**
 * The type data of EAP-SIM, EAP-AKA and EAP-AKA′ messages (RFC 4186 §8.1, RFC 4187 §8.1, ADR 0061): a subtype, two
 * reserved bytes and attributes, each a type, a length in 4-byte units and a value. Building and reading; a message
 * that does not parse yields {@code null}, never an exception.
 */
public final class SimMessage {

    public static final int AT_RAND = 1;
    public static final int AT_AUTN = 2;
    public static final int AT_RES = 3;
    public static final int AT_AUTS = 4;
    public static final int AT_PADDING = 6;
    public static final int AT_NONCE_MT = 7;
    public static final int AT_PERMANENT_ID_REQ = 10;
    public static final int AT_MAC = 11;
    public static final int AT_NOTIFICATION = 12;
    public static final int AT_ANY_ID_REQ = 13;
    public static final int AT_IDENTITY = 14;
    public static final int AT_VERSION_LIST = 15;
    public static final int AT_SELECTED_VERSION = 16;
    public static final int AT_FULLAUTH_ID_REQ = 17;
    public static final int AT_COUNTER = 19;
    public static final int AT_COUNTER_TOO_SMALL = 20;
    public static final int AT_NONCE_S = 21;
    public static final int AT_CLIENT_ERROR_CODE = 22;
    public static final int AT_KDF_INPUT = 23;
    public static final int AT_KDF = 24;
    public static final int AT_IV = 129;
    public static final int AT_ENCR_DATA = 130;
    public static final int AT_NEXT_PSEUDONYM = 132;
    public static final int AT_NEXT_REAUTH_ID = 133;
    public static final int AT_CHECKCODE = 134;
    public static final int AT_RESULT_IND = 135;

    private final int subtype;

    private final Int2ObjectHashMap<byte[]> attributes;
    private final int macOffset;

    private SimMessage(int subtype, Int2ObjectHashMap<byte[]> attributes, int macOffset) {
        this.subtype = subtype;
        this.attributes = attributes;
        this.macOffset = macOffset;
    }

    public int subtype() {
        return subtype;
    }

    /** The value of an attribute (after its type and length bytes), or {@code null}. */
    public byte[] get(int type) {
        return attributes.get(type);
    }

    public boolean has(int type) {
        return attributes.containsKey(type);
    }

    /** Offset of AT_MAC's MAC within the type data, -1 if absent. */
    public int macOffset() {
        return macOffset;
    }

    /**
     * Parses type data; {@code null} if an attribute is truncated, has length 0, or appears twice. Unknown attributes
     * below 128 are not skippable (RFC 4187 §8.1): a message with one is refused; 128 and above are skipped.
     */
    public static SimMessage parse(byte[] data) {
        if (data.length < 3) {
            return null;
        }
        Int2ObjectHashMap<byte[]> attributes = new Int2ObjectHashMap<>();
        int mac = -1;
        int at = 3;
        while (at < data.length) {
            if (at + 2 > data.length) {
                return null;
            }
            int type = data[at] & 0xFF;
            int length = (data[at + 1] & 0xFF) * 4;
            if (length == 0 || at + length > data.length || attributes.containsKey(type)) {
                return null;
            }
            if (!known(type) && type < 128) {
                return null;
            }
            attributes.put(type, Arrays.copyOfRange(data, at + 2, at + length));
            if (type == AT_MAC) {
                if (length != 20) {
                    return null; // two reserved bytes and the 16 of the MAC: nothing else is one
                }
                mac = at + 4;
            }
            at += length;
        }
        return new SimMessage(data[0] & 0xFF, attributes, mac);
    }

    private static boolean known(int type) {
        return switch (type) {
            case AT_RAND,
                    AT_AUTN,
                    AT_RES,
                    AT_AUTS,
                    AT_PADDING,
                    AT_NONCE_MT,
                    AT_PERMANENT_ID_REQ,
                    AT_MAC,
                    AT_NOTIFICATION,
                    AT_ANY_ID_REQ,
                    AT_IDENTITY,
                    AT_VERSION_LIST,
                    AT_SELECTED_VERSION,
                    AT_FULLAUTH_ID_REQ,
                    AT_COUNTER,
                    AT_COUNTER_TOO_SMALL,
                    AT_NONCE_S,
                    AT_CLIENT_ERROR_CODE,
                    AT_KDF_INPUT,
                    AT_KDF,
                    AT_IV,
                    AT_ENCR_DATA,
                    AT_NEXT_PSEUDONYM,
                    AT_NEXT_REAUTH_ID,
                    AT_CHECKCODE,
                    AT_RESULT_IND -> true;
            default -> false;
        };
    }

    /** The value of a variable-length attribute that starts with its actual length in bytes (AT_IDENTITY, …). */
    public static byte[] lengthPrefixed(byte[] value) {
        if (value == null || value.length < 2) {
            return null;
        }
        int n = ((value[0] & 0xFF) << 8) | (value[1] & 0xFF);
        return n > value.length - 2 ? null : Arrays.copyOfRange(value, 2, 2 + n);
    }

    /** Builds type data: a subtype, then attributes in order. */
    public static final class Builder {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();
        private int macOffset = -1;

        public Builder(int subtype) {
            out.write(subtype);
            out.write(0);
            out.write(0);
        }

        /** An attribute whose value (after type and length) is {@code value}, padded with zeros to 4 bytes. */
        public Builder add(int type, byte[] value) {
            int length = (2 + value.length + 3) / 4 * 4;
            out.write(type);
            out.write(length / 4);
            out.writeBytes(value);
            out.writeBytes(new byte[length - 2 - value.length]);
            return this;
        }

        /** Two reserved bytes, then {@code value}: AT_RAND (several RANDs), AT_AUTN, AT_NONCE_*, AT_IV. */
        public Builder reserved(int type, byte[] value) {
            byte[] v = new byte[2 + value.length];
            System.arraycopy(value, 0, v, 2, value.length);
            return add(type, v);
        }

        /** Its actual length in bytes, then {@code value}: AT_IDENTITY, AT_KDF_INPUT, AT_NEXT_PSEUDONYM, … */
        public Builder lengthPrefixed(int type, byte[] value) {
            byte[] v = new byte[2 + value.length];
            v[0] = (byte) (value.length >>> 8);
            v[1] = (byte) value.length;
            System.arraycopy(value, 0, v, 2, value.length);
            return add(type, v);
        }

        /** A 16-bit value: AT_KDF, AT_NOTIFICATION, AT_COUNTER, AT_SELECTED_VERSION, … */
        public Builder uint16(int type, int value) {
            return add(type, new byte[] {(byte) (value >>> 8), (byte) value});
        }

        /** AT_MAC with zeros, its position remembered for signing it afterwards. */
        public Builder mac() {
            macOffset = out.size() + 4;
            return add(AT_MAC, new byte[18]);
        }

        public byte[] build() {
            return out.toByteArray();
        }

        public int macOffset() {
            return macOffset;
        }
    }

    /**
     * Adds AT_MAC to {@code b} and signs it: HMAC-SHA1-128 over the packet with the MAC zeroed and {@code extra}
     * (RFC 4186 §10.14, RFC 4187 §10.15), HMAC-SHA-256-128 for EAP-AKA′ (RFC 9048). Returns the type data.
     *
     * @param code the packet's code: a request from the server, a response from the peer
     * @param extra what the MAC covers after the packet (EAP-SIM: NONCE_MT or the SRESes), or {@code null}
     */
    public static byte[] sign(Builder b, int code, int identifier, int type, byte[] kAut, byte[] extra) {
        byte[] data = b.mac().build();
        byte[] mac = mac(type, kAut, packet(code, identifier, type, data, b.macOffset()), extra);
        System.arraycopy(mac, 0, data, b.macOffset(), 16);
        return data;
    }

    /** Whether {@code data}, parsed as {@code m}, carries an AT_MAC that {@link #sign} would have computed. */
    public static boolean verify(
            byte[] data, SimMessage m, int code, int identifier, int type, byte[] kAut, byte[] extra) {
        int at = m.macOffset();
        if (at < 0) {
            return false;
        }
        byte[] expected = mac(type, kAut, packet(code, identifier, type, data, at), extra);
        return java.security.MessageDigest.isEqual(expected, Arrays.copyOfRange(data, at, at + 16));
    }

    private static byte[] mac(int type, byte[] kAut, byte[] packet, byte[] extra) {
        return type == EapPacket.TYPE_AKA_PRIME
                ? SimKeys.macSha256(kAut, packet, extra)
                : SimKeys.macSha1(kAut, packet, extra);
    }

    /**
     * The whole EAP packet over which AT_MAC is computed: code, identifier, length, type, then the type data with the
     * MAC zeroed (RFC 4186 §10.14).
     */
    public static byte[] packet(int code, int identifier, int type, byte[] data, int macOffset) {
        byte[] p = new byte[5 + data.length];
        p[0] = (byte) code;
        p[1] = (byte) identifier;
        p[2] = (byte) (p.length >>> 8);
        p[3] = (byte) p.length;
        p[4] = (byte) type;
        System.arraycopy(data, 0, p, 5, data.length);
        if (macOffset >= 0) {
            Arrays.fill(p, 5 + macOffset, 5 + macOffset + 16, (byte) 0);
        }
        return p;
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.radius.codec.RadiusPacket;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import org.agrona.DirectBuffer;

/**
 * What an Access-Accept gives the device, in a few words, for the authentication log (ADR 0058, amended): the VLAN
 * (Tunnel-Private-Group-Id), Session-Timeout, Filter-Id, the speed (WISPr's Bandwidth-Max-Down and -Up, Huawei's
 * Output- and Input-Average-Rate, one vendor's pair and never mixed; MikroTik's Rate-Limit as it is written) and the
 * address (Framed-IP-Address). Read from the reply as it is sent; built only when the log is written. Secrets and
 * other attributes are left out; a control character in a value is {@code ?}.
 */
final class ReplySummary {

    static final int FRAMED_IP_ADDRESS = 8;
    static final int FILTER_ID = 11;
    static final int SESSION_TIMEOUT = 27;
    static final int TUNNEL_PRIVATE_GROUP_ID = 81;
    static final int VENDOR_SPECIFIC = 26;
    static final int WISPR = 14122;
    static final int WISPR_BANDWIDTH_MAX_UP = 7;
    static final int WISPR_BANDWIDTH_MAX_DOWN = 8;
    static final int HUAWEI = 2011;
    static final int HUAWEI_INPUT_AVERAGE_RATE = 2; // from the user: up
    static final int HUAWEI_OUTPUT_AVERAGE_RATE = 5; // to the user: down
    static final int MIKROTIK = 14988;
    static final int MIKROTIK_RATE_LIMIT = 8;

    private ReplySummary() {}

    /**
     * The summary of the attributes in {@code reply} after the header, {@code length} bytes of them; {@code null} when
     * none of those it names is there.
     */
    static String of(DirectBuffer reply, int length) {
        String vlan = null;
        String filter = null;
        long timeout = -1;
        String address = null;
        long wisprDown = -1;
        long wisprUp = -1;
        long huaweiDown = -1;
        long huaweiUp = -1;
        String rateLimit = null;
        int at = RadiusPacket.HEADER_LENGTH;
        int end = RadiusPacket.HEADER_LENGTH + length;
        while (at + 2 <= end) {
            int type = reply.getByte(at) & 0xFF;
            int size = reply.getByte(at + 1) & 0xFF;
            if (size < 2 || at + size > end) {
                break; // not well formed: what was read so far
            }
            int value = at + 2;
            int valueLength = size - 2;
            switch (type) {
                case TUNNEL_PRIVATE_GROUP_ID -> {
                    // RFC 2868 §3.6: a first byte from 0x01 to 0x1F is a tag, not part of the value
                    int skip = valueLength > 0 && (reply.getByte(value) & 0xFF) <= 0x1F ? 1 : 0;
                    vlan = text(reply, value + skip, valueLength - skip);
                }
                case FILTER_ID -> filter = text(reply, value, valueLength);
                case SESSION_TIMEOUT -> {
                    if (valueLength == 4) {
                        timeout = reply.getInt(value, ByteOrder.BIG_ENDIAN) & 0xFFFFFFFFL;
                    }
                }
                case FRAMED_IP_ADDRESS -> {
                    if (valueLength == 4) {
                        address = (reply.getByte(value) & 0xFF) + "." + (reply.getByte(value + 1) & 0xFF) + "."
                                + (reply.getByte(value + 2) & 0xFF) + "." + (reply.getByte(value + 3) & 0xFF);
                    }
                }
                case VENDOR_SPECIFIC -> {
                    // RFC 2865 §5.26: the vendor, then its own attributes, each a type, a length and the value
                    if (valueLength < 6) {
                        break;
                    }
                    int vendor = reply.getInt(value, ByteOrder.BIG_ENDIAN);
                    int sub = value + 4;
                    int subEnd = value + valueLength;
                    while (sub + 2 <= subEnd) {
                        int subType = reply.getByte(sub) & 0xFF;
                        int subSize = reply.getByte(sub + 1) & 0xFF;
                        if (subSize < 2 || sub + subSize > subEnd) {
                            break; // not well formed: what was read so far
                        }
                        int subValue = sub + 2;
                        int subLength = subSize - 2;
                        long number = subLength == 4 ? reply.getInt(subValue, ByteOrder.BIG_ENDIAN) & 0xFFFFFFFFL : -1;
                        if (vendor == WISPR && subType == WISPR_BANDWIDTH_MAX_DOWN && number >= 0) {
                            wisprDown = number;
                        } else if (vendor == WISPR && subType == WISPR_BANDWIDTH_MAX_UP && number >= 0) {
                            wisprUp = number;
                        } else if (vendor == HUAWEI && subType == HUAWEI_OUTPUT_AVERAGE_RATE && number >= 0) {
                            huaweiDown = number;
                        } else if (vendor == HUAWEI && subType == HUAWEI_INPUT_AVERAGE_RATE && number >= 0) {
                            huaweiUp = number;
                        } else if (vendor == MIKROTIK && subType == MIKROTIK_RATE_LIMIT && subLength > 0) {
                            rateLimit = text(reply, subValue, subLength);
                        }
                        sub += subSize;
                    }
                }
                default -> {
                    // not summarized
                }
            }
            at += size;
        }
        // one vendor's pair, never one vendor's down with another's up: WISPr's, else Huawei's
        boolean wispr = wisprDown >= 0 || wisprUp >= 0;
        long down = wispr ? wisprDown : huaweiDown;
        long up = wispr ? wisprUp : huaweiUp;
        StringBuilder out = new StringBuilder();
        if (vlan != null) {
            out.append("VLAN ").append(vlan);
        }
        if (timeout >= 0) {
            out.append(out.isEmpty() ? "" : " · ")
                    .append("Session-Timeout ")
                    .append(timeout)
                    .append(" s");
        }
        if (filter != null) {
            out.append(out.isEmpty() ? "" : " · ").append("Filter-Id ").append(filter);
        }
        if (down >= 0 || up >= 0) { // "Speed 10 Mbit/s down, 2 Mbit/s up"
            out.append(out.isEmpty() ? "" : " · ").append("Speed ");
            if (down >= 0) {
                out.append(rate(down)).append(" down");
            }
            if (up >= 0) {
                out.append(down >= 0 ? ", " : "").append(rate(up)).append(" up");
            }
        }
        if (rateLimit != null) { // MikroTik's own words: rx/tx as the router sees them, e.g. 2M/10M
            out.append(out.isEmpty() ? "" : " · ").append("Rate-Limit ").append(rateLimit);
        }
        if (address != null) {
            out.append(out.isEmpty() ? "" : " · ").append("IP ").append(address);
        }
        return out.isEmpty() ? null : out.toString();
    }

    /** Bits per second in the largest whole unit: {@code 10 Mbit/s}, {@code 512 kbit/s}, {@code 1500 bit/s}. */
    static String rate(long bitsPerSecond) {
        if (bitsPerSecond > 0 && bitsPerSecond % 1_000_000_000 == 0) {
            return bitsPerSecond / 1_000_000_000 + " Gbit/s";
        }
        if (bitsPerSecond > 0 && bitsPerSecond % 1_000_000 == 0) {
            return bitsPerSecond / 1_000_000 + " Mbit/s";
        }
        if (bitsPerSecond > 0 && bitsPerSecond % 1_000 == 0) {
            return bitsPerSecond / 1_000 + " kbit/s";
        }
        return bitsPerSecond + " bit/s";
    }

    /** A value as text; a control character (a NUL fails the log's batch in PostgreSQL) is {@code ?}. */
    private static String text(DirectBuffer reply, int offset, int length) {
        byte[] bytes = new byte[Math.max(0, length)];
        reply.getBytes(offset, bytes);
        for (int i = 0; i < bytes.length; i++) {
            if ((bytes[i] & 0xFF) < 0x20 || bytes[i] == 0x7F) {
                bytes[i] = '?';
            }
        }
        return new String(bytes, StandardCharsets.UTF_8);
    }
}

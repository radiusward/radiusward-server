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
 * (Tunnel-Private-Group-Id), Session-Timeout, Filter-Id and the address (Framed-IP-Address). Read from the reply as it
 * is sent; built only when the log is written. Secrets and other attributes are left out.
 */
final class ReplySummary {

    static final int FRAMED_IP_ADDRESS = 8;
    static final int FILTER_ID = 11;
    static final int SESSION_TIMEOUT = 27;
    static final int TUNNEL_PRIVATE_GROUP_ID = 81;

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
                default -> {
                    // not summarized
                }
            }
            at += size;
        }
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
        if (address != null) {
            out.append(out.isEmpty() ? "" : " · ").append("IP ").append(address);
        }
        return out.isEmpty() ? null : out.toString();
    }

    private static String text(DirectBuffer reply, int offset, int length) {
        byte[] bytes = new byte[Math.max(0, length)];
        reply.getBytes(offset, bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }
}

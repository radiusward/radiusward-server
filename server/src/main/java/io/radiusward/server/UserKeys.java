/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import org.agrona.DirectBuffer;

/**
 * Keys of users and devices for simultaneous use (ADR 0023), computed alike on the accounting path, the access path
 * and every RADIUS server. Allocation-free; 0 means none.
 */
public final class UserKeys {

    private UserKeys() {}

    /** The User-Name, ASCII letters folded to lower case, hashed to 64 bits; 0 if empty. */
    public static long user(DirectBuffer buffer, int offset, int length) {
        if (length <= 0) {
            return 0;
        }
        long h = 0xcbf2_9ce4_8422_2325L;
        for (int i = 0; i < length; i++) {
            int c = buffer.getByte(offset + i) & 0xFF;
            if (c >= 'A' && c <= 'Z') {
                c += 'a' - 'A';
            }
            h = (h ^ c) * 0x0000_0100_0000_01B3L;
        }
        h = mix(h);
        return h == 0 ? 1 : h;
    }

    /**
     * The Calling-Station-Id: a MAC address in any notation ({@code AA-BB-CC-DD-EE-FF}, {@code aabb.ccdd.eeff},
     * {@code aabbccddeeff}) as its 48 bits, so all notations match; anything else hashed (ASCII case folded). 0 if
     * empty.
     */
    public static long device(DirectBuffer buffer, int offset, int length) {
        if (length <= 0) {
            return 0;
        }
        long mac = 0;
        int digits = 0;
        boolean macLike = true;
        for (int i = 0; i < length && macLike; i++) {
            int c = buffer.getByte(offset + i) & 0xFF;
            int v = Character.digit(c, 16);
            if (v >= 0 && c < 0x80) {
                mac = (mac << 4) | v;
                digits++;
            } else if (c != '-' && c != ':' && c != '.' && c != ' ') {
                macLike = false;
            }
        }
        if (macLike && digits == 12) {
            return mac | (1L << 48); // never 0, even for 00:00:00:00:00:00
        }
        return user(buffer, offset, length) | Long.MIN_VALUE; // apart from every MAC
    }

    /**
     * The key of a user of a virtual server (ADR 0074, V3): {@code default}'s ({@code salt} 0) is {@link #user} as
     * before, so sessions and Simultaneous-Use of a cluster without virtual servers never change; another virtual
     * server's mixes its {@link #salt} in, so "alice" there is another user than "alice" in {@code default}. The SIM
     * sequence numbers stay on {@link #user}: they belong to the card, not to a virtual server.
     */
    public static long user(long salt, DirectBuffer buffer, int offset, int length) {
        long h = user(buffer, offset, length);
        if (salt == 0 || h == 0) {
            return h;
        }
        h = mix(h ^ salt);
        return h == 0 ? 1 : h;
    }

    /**
     * What a virtual server mixes into its users' keys: 0 for {@code default}, else a hash of its name, the same on
     * every RADIUS server and across restarts.
     */
    public static long salt(String virtualServer) {
        if (VirtualServers.DEFAULT.equals(virtualServer)) {
            return 0;
        }
        long h = 0xcbf2_9ce4_8422_2325L;
        for (byte b : ("virtual-server:" + virtualServer).getBytes(java.nio.charset.StandardCharsets.UTF_8)) {
            h = (h ^ (b & 0xFF)) * 0x0000_0100_0000_01B3L;
        }
        h = mix(h);
        return h == 0 ? 1 : h;
    }

    /**
     * The salts after a reload: every virtual server's by index, and a removed one's kept from {@code previous} (its
     * index is never given again), so requests already on their way stay keyed as its own, never as {@code default}'s.
     */
    static long[] salts(long[] previous, VirtualServers servers) {
        long[] salts = java.util.Arrays.copyOf(previous, Math.max(previous.length, servers.size()));
        for (VirtualServers.VirtualServer v : servers.all()) {
            salts[v.index()] = salt(v.name());
        }
        return salts;
    }

    /** The salts of every virtual server, by index. */
    static long[] salts(VirtualServers servers) {
        long[] salts = new long[servers.size()];
        for (VirtualServers.VirtualServer v : servers.all()) {
            salts[v.index()] = salt(v.name());
        }
        return salts;
    }

    private static long mix(long h) {
        h ^= h >>> 33;
        h *= 0xff51_afd7_ed55_8ccdL;
        h ^= h >>> 33;
        h *= 0xc4ce_b9fe_1a85_ec53L;
        return h ^ (h >>> 33);
    }
}

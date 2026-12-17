/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import java.net.DatagramSocket;
import java.net.ServerSocket;

/**
 * Free ports for test clusters and servers, chosen below the operating systems' ephemeral port ranges. When test
 * classes run in several JVMs at once ({@code radiusward.fork}, set from Failsafe's fork number), each JVM draws from
 * its own contiguous quarter of the ranges, whole clusters inside it: a port checked free is bound a moment later, and
 * two JVMs must not pick it both.
 */
public final class Ports {

    /** At most this many JVMs share the ranges without overlapping. */
    static final int FORK_SLOTS = 4;

    private Ports() {}

    /** This JVM's share, 0 to {@link #FORK_SLOTS} - 1. */
    static int share() {
        return Math.floorMod(Integer.getInteger("radiusward.fork", 1) - 1, FORK_SLOTS);
    }

    /**
     * A random number in this JVM's quarter of {@code [0, bound)}, leaving room for {@code span} consecutive numbers
     * inside it: a cluster uses {@code members} consecutive steps of 100 ports, which must not reach into the quarter
     * of another JVM.
     */
    private static int draw(int bound, int span) {
        int perShare = bound / FORK_SLOTS;
        return share() * perShare + (int) (Math.random() * (perShare - span + 1));
    }

    /**
     * A base port where every member's 6 UDP ports ({@code base + 100 * member + 0..5}) are free, below the ephemeral
     * port ranges (Linux from 32768, macOS from 49152): a port checked free there can still be taken by a client's
     * ephemeral socket (an Aeron egress or archive response channel) before the member binds it.
     */
    public static int freePortBase(int members) {
        for (int attempt = 0; attempt < 100; attempt++) {
            int base = 20_000 + draw(120, members) * 100; // highest port 32_205
            if (allFree(base, members)) {
                return base;
            }
        }
        throw new IllegalStateException("no free port range");
    }

    /** Where each share's next port is looked for; -1 before its first, which starts at a random place. */
    private static final int[] next = {-1, -1, -1, -1};

    /**
     * A single port free for TCP and UDP, 10000–19999: below the ephemeral ranges and the cluster ports. Handed out in
     * turn through this JVM's share from a random start, so none is handed out twice before the whole share has been:
     * a test draws several and binds them later, and a repeat would be bound twice.
     */
    public static synchronized int freePort() {
        int perShare = 10_000 / FORK_SLOTS;
        int share = share();
        if (next[share] < 0) {
            next[share] = (int) (Math.random() * perShare);
        }
        for (int attempt = 0; attempt < perShare; attempt++) {
            int port = 10_000 + share * perShare + next[share];
            next[share] = (next[share] + 1) % perShare;
            try (ServerSocket tcp = new ServerSocket(port);
                    DatagramSocket udp = new DatagramSocket(port)) {
                if (tcp.getLocalPort() == port && udp.getLocalPort() == port) {
                    return port;
                }
            } catch (Exception e) {
                // taken, try another
            }
        }
        throw new IllegalStateException("no free port");
    }

    private static boolean allFree(int base, int members) {
        for (int i = 0; i < members; i++) {
            for (int o = 0; o < 6; o++) {
                try (DatagramSocket s = new DatagramSocket(base + 100 * i + o)) {
                    s.setReuseAddress(false);
                } catch (Exception e) {
                    return false;
                }
            }
        }
        return true;
    }
}

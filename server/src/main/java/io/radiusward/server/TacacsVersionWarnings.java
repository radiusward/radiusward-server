/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.util.Arrays;
import java.util.concurrent.TimeUnit;

/**
 * Logins refused for the wrong header minor version (RFC 8907 §5.4.2), per device: when the log should say so again,
 * and how many were refused since it last did. The first refusal of a device is reported at once, later ones at most
 * every {@link #INTERVAL} with their count, so a device that keeps trying cannot flood the log. Used by the TACACS+
 * thread only; no allocation.
 */
final class TacacsVersionWarnings {

    static final long INTERVAL = TimeUnit.MINUTES.toNanos(1);

    private final long[] warnedAt;
    private final int[] since;

    TacacsVersionWarnings(int devices) {
        warnedAt = new long[Math.max(1, devices)];
        since = new int[warnedAt.length];
        Arrays.fill(warnedAt, Long.MIN_VALUE);
    }

    /**
     * Counts a refused login of {@code device} at {@code now} (nanoseconds).
     *
     * @return the refusals to report now, this one included; 0 when the log said so less than {@link #INTERVAL} ago
     */
    int refused(int device, long now) {
        since[device]++;
        if (warnedAt[device] != Long.MIN_VALUE && now - warnedAt[device] < INTERVAL) {
            return 0;
        }
        warnedAt[device] = now;
        int count = since[device];
        since[device] = 0;
        return count;
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

/**
 * What a reload does to one port of a virtual server (ADR 0074, V5a), for the UDP sockets ({@link
 * VirtualServerSockets}) and the stream listeners ({@link Listeners}) alike, from what listens, drains and failed for
 * it now. The callers carry it out with their own sockets.
 */
final class PortPlan {

    private PortPlan() {}

    /** One socket of the virtual server and kind as it is now. */
    record Socket(String host, int configuredPort, int boundPort) {

        /** Whether it is on {@code wanted} of {@code host}: its configured or bound port; never for 0 (any port). */
        boolean on(String host, int wanted) {
            return this.host.equals(host) && wanted != 0 && (wanted == configuredPort || wanted == boundPort);
        }
    }

    enum Step {
        /** The kind is gone from the virtual server: close every socket of it, its devices cannot use it any more. */
        CLOSE,
        /** As it was (0: any free port, the one bound kept); a failed attempt is over. */
        KEEP,
        /** Moved back to a port still draining: that one listens again, the current one drains. */
        LISTEN_AGAIN,
        /** The same port that failed: tried again in its own place, so retries never use up places. */
        RETRY,
        /** A new port: opened in a new place; the current one drains once it listens, a failed attempt is over. */
        OPEN
    }

    /**
     * @param host the virtual server's address
     * @param wanted its port of the kind; {@code -1}: none, {@code 0}: any free one
     * @param current the socket listening now, or {@code null}
     * @param draining a draining socket on {@code wanted} ({@link Socket#on}), or {@code null}
     * @param failed the attempt that failed, or {@code null}
     */
    static Step decide(String host, int wanted, Socket current, Socket draining, Socket failed) {
        if (wanted < 0) {
            return Step.CLOSE;
        }
        if (current != null && current.host().equals(host) && (wanted == 0 || wanted == current.configuredPort())) {
            return Step.KEEP;
        }
        if (draining != null) {
            return Step.LISTEN_AGAIN;
        }
        if (failed != null && failed.host().equals(host) && failed.configuredPort() == wanted) {
            return Step.RETRY;
        }
        return Step.OPEN;
    }
}

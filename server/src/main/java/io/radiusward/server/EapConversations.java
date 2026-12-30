/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.util.concurrent.atomic.AtomicInteger;
import org.agrona.collections.Object2ObjectHashMap;

/**
 * EAP conversations between their round trips (ADR 0026), keyed by the {@code State} the RADIUS server sent: a fresh random
 * 16-byte token every round, so a {@code State} is good for exactly one response — taking a conversation out removes
 * it, and it goes back under a new token. Node-local: a conversation continues on the RADIUS server that started it.
 *
 * <p>Shared by all workers: 16 stripes of Agrona maps, each behind its own lock. Bounded in count; when the table is
 * full, expired conversations are swept from every stripe before a new one is refused.
 */
final class EapConversations {

    /** One conversation between round trips. */
    static final class Conversation {
        final String nas;
        final String identity;
        /** The device's Calling-Station-Id and the virtual server, for the log if it gives up (ADR 0058). */
        String station;

        String virtualServer = VirtualServers.DEFAULT;
        /** When this server last answered it (milliseconds), for the log if it gives up. */
        long lastRound;

        EapMethod method;
        int identifier;
        int rounds;
        long expires;
        /** The first cause a round recorded; the reject may come rounds later (PEAP ends the tunnel first). */
        String reason;

        /** The id its traced rounds share (ADR 0052), given at its first traced round; {@code null}: none traced. */
        String traceId;

        /** The reply attributes of the home server that accepted the inner user (ADR 0044), for our Accept. */
        byte[] proxiedReply;

        Conversation(String nas, String identity) {
            this.nas = nas;
            this.identity = identity;
        }
    }

    private record Key(long hi, long lo) {}

    /** One lock stripe: a map and the lock that guards it (an array of it needs no generic array). */
    private static final class Stripe {
        final Object2ObjectHashMap<Key, Conversation> map = new Object2ObjectHashMap<>();
    }

    private static final int STRIPE_COUNT = 16;
    private final Stripe[] stripes = new Stripe[STRIPE_COUNT];
    private final AtomicInteger size = new AtomicInteger();
    private final int capacity;
    private final SecureRandom random = new SecureRandom();

    EapConversations(int capacity) {
        this.capacity = capacity;
        for (int i = 0; i < STRIPE_COUNT; i++) {
            stripes[i] = new Stripe();
        }
    }

    /**
     * Keeps {@code c} until its peer answers; returns the 16-byte State to send, or {@code null} when the table is
     * full (the request is then not answered).
     */
    byte[] put(Conversation c, long now) {
        byte[] state = new byte[16];
        random.nextBytes(state);
        Key key = key(state);
        if (size.get() >= capacity) {
            for (Stripe s : stripes) {
                synchronized (s) {
                    sweep(s.map, now);
                }
            }
            if (size.get() >= capacity) {
                return null;
            }
        }
        Stripe stripe = stripes[stripe(key)];
        synchronized (stripe) {
            stripe.map.put(key, c);
            size.incrementAndGet();
        }
        return state;
    }

    /** Puts a taken conversation back under the same State (its request was not answered; the peer will retry). */
    void putBack(byte[] state, Conversation c, long now) {
        Key key = key(state);
        Stripe stripe = stripes[stripe(key)];
        synchronized (stripe) {
            if (stripe.map.put(key, c) == null) {
                size.incrementAndGet();
            }
        }
    }

    /** Takes the conversation of {@code state} out, if it exists, is not expired and belongs to {@code nas}. */
    Conversation take(byte[] state, String nas, long now) {
        if (state.length != 16) {
            return null;
        }
        Key key = key(state);
        Stripe stripe = stripes[stripe(key)];
        Conversation c;
        synchronized (stripe) {
            c = stripe.map.remove(key);
            if (c != null) {
                size.decrementAndGet();
            }
        }
        if (c != null && c.expires - now <= 0) {
            expired(c); // its device came back too late: still logged as abandoned
            return null;
        }
        if (c == null || !c.nas.equals(nas)) {
            return null; // unknown, used, or another NAS presenting it
        }
        return c;
    }

    int size() {
        return size.get();
    }

    /**
     * Takes every expired conversation out and hands it to {@code abandoned}: its device stopped answering before the
     * method ended (ADR 0058, amended). Called at most once a second, off any one request's critical path.
     */
    void sweepExpired(long now, java.util.function.Consumer<Conversation> abandoned) {
        for (Conversation c = expired.poll(); c != null; c = expired.poll()) {
            expiredWaiting.decrementAndGet();
            abandoned.accept(c);
        }
        for (Stripe s : stripes) {
            java.util.List<Conversation> out = null;
            synchronized (s) {
                var it = s.map.values().iterator();
                while (it.hasNext()) {
                    Conversation c = it.next();
                    if (c.expires - now <= 0) {
                        it.remove();
                        size.decrementAndGet();
                        if (out == null) {
                            out = new java.util.ArrayList<>();
                        }
                        out.add(c);
                    }
                }
            }
            if (out != null) {
                out.forEach(abandoned); // outside the lock
            }
        }
    }

    private void sweep(Object2ObjectHashMap<Key, Conversation> stripe, long now) {
        var it = stripe.values().iterator();
        while (it.hasNext()) {
            Conversation c = it.next();
            if (c.expires - now <= 0) {
                it.remove();
                size.decrementAndGet();
                expired(c); // swept because the table is full: still logged as abandoned
            }
        }
    }

    /** At most this many expired conversations wait for {@link #sweepExpired}; beyond, they are only counted. */
    static final int EXPIRED_MAX = 4096;

    private final java.util.concurrent.ConcurrentLinkedQueue<Conversation> expired =
            new java.util.concurrent.ConcurrentLinkedQueue<>();
    private final AtomicInteger expiredWaiting = new AtomicInteger();
    private final java.util.concurrent.atomic.AtomicLong expiredDropped = new java.util.concurrent.atomic.AtomicLong();

    /** An expired conversation taken out elsewhere than by {@link #sweepExpired}, kept for it. */
    private void expired(Conversation c) {
        if (expiredWaiting.incrementAndGet() <= EXPIRED_MAX) {
            expired.add(c);
        } else {
            expiredWaiting.decrementAndGet();
            expiredDropped.incrementAndGet();
        }
    }

    /** Expired conversations not logged because too many waited (more than {@link #EXPIRED_MAX} in a second). */
    long expiredDropped() {
        return expiredDropped.get();
    }

    private static Key key(byte[] state) {
        ByteBuffer b = ByteBuffer.wrap(state);
        return new Key(b.getLong(), b.getLong());
    }

    private static int stripe(Key key) {
        return (int) ((key.hi() ^ key.lo()) >>> 60) & (STRIPE_COUNT - 1);
    }
}

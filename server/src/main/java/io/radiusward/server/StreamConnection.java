/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import javax.net.ssl.SSLEngine;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * One RadSec (RFC 6614) or plain TCP (RFC 6613) connection of the {@link RadsecAgent}: the RADIUS packets found in the
 * stream, each forwarded to the agent that decides it; the socket and TLS are {@link StreamPeer}'s. Used on the
 * agent's thread only.
 */
final class StreamConnection extends StreamPeer {

    /** The TLS handshake of a connection is done: the agent binds it to its NAS entry. */
    interface Handshakes {
        void established(StreamConnection c) throws IOException;
    }

    final int index;
    final int generation;
    /** Plain TCP (no engine): {@link RadsecAgent#AUTH_PORT} or {@link RadsecAgent#ACCOUNTING_PORT}; 0 for TLS. */
    final int port;
    /** The agent's counters this connection counts in: RadSec's, or plain TCP's. */
    final EnumCounters<RadsecAgent.Counter> counters;

    /** Index in {@link RadsecLink#clients} once the handshake is done and the NAS known; -1 before. */
    int nas = -1;

    /**
     * The agent that decides its next packet was full: the packet stays in the plaintext buffer and the socket is not
     * read until {@link #resumeDispatch} hands it over, so TCP holds the NAS back and nothing is dropped.
     */
    boolean paused;

    /** In the agent's list of paused connections. */
    boolean listed;

    private final RadsecPeers peers;
    private final Handshakes handshakes;
    private final UnsafeBuffer appView;

    StreamConnection(
            int index,
            int generation,
            SocketChannel channel,
            SSLEngine engine,
            long now,
            int port,
            EnumCounters<RadsecAgent.Counter> counters,
            RadsecPeers peers,
            Handshakes handshakes,
            HandshakeTasks tasks)
            throws IOException {
        super(
                channel,
                engine,
                now,
                tasks,
                RadiusPacket.MAX_LENGTH,
                engine == null ? 2 * RadiusPacket.MAX_LENGTH : RadiusPacket.MAX_LENGTH);
        this.index = index;
        this.generation = generation;
        this.port = port;
        this.counters = counters;
        this.peers = peers;
        this.handshakes = handshakes;
        this.appView = new UnsafeBuffer(appIn);
    }

    long route() {
        return RadsecLink.route(index, generation);
    }

    /**
     * Reads what arrived and acts on it: handshake steps, then packets to the deciding agents; then writes what that
     * produced.
     *
     * @return {@code false} if the peer closed the connection
     * @throws IOException on a broken connection, a failed handshake or a malformed packet (RFC 6613 §2.6.4: close)
     */
    boolean read(long now) throws IOException {
        if (paused) {
            return true; // not asked for reads meanwhile
        }
        if (engine == null) {
            if (channel.read(appIn) < 0) {
                return false;
            }
            lastActivity = now;
            dispatch();
            flush();
            return true;
        }
        return readTls(now);
    }

    @Override
    boolean holdReads() {
        return paused;
    }

    @Override
    void handshakePoolFull() {
        counters.increment(RadsecAgent.Counter.HANDSHAKE_POOL_FULL);
    }

    @Override
    public boolean deliver() throws IOException {
        dispatch();
        return !paused;
    }

    /**
     * Offers the packet that waited, and what follows it, to the deciding agents again; then reads on if they took
     * everything. On the agent's thread.
     *
     * @return {@code false} if the peer closed TLS
     */
    boolean resumeDispatch(long now) throws IOException {
        paused = false;
        dispatch();
        if (paused) {
            return true; // still full
        }
        lastActivity = now;
        boolean open = engine == null || tasksPending || drive();
        if (open) {
            flush(); // asks for reads again
        }
        return open;
    }

    @Override
    public void finished() throws IOException {
        if (nas < 0) {
            handshakes.established(this);
        }
    }

    /** Whole RADIUS packets from the plaintext, each to the agent that decides it. */
    private void dispatch() throws IOException {
        ByteBuffer in = appIn;
        in.flip();
        try {
            while (in.remaining() >= 4) { // code, identifier, length: enough to judge the length
                int at = in.position();
                int length = in.getShort(at + 2) & 0xFFFF;
                if (length < RadiusPacket.HEADER_LENGTH || length > RadiusPacket.MAX_LENGTH || nas < 0) {
                    counters.increment(RadsecAgent.Counter.MALFORMED);
                    throw new IOException("malformed RADIUS packet over TCP"); // RFC 6613 §2.6.4: close
                }
                if (in.remaining() < length) {
                    break;
                }
                int code = in.get(at) & 0xFF;
                if ((port == RadsecAgent.AUTH_PORT && code == RadiusCode.ACCOUNTING_REQUEST)
                        || (port == RadsecAgent.ACCOUNTING_PORT && code == RadiusCode.ACCESS_REQUEST)) {
                    counters.increment(RadsecAgent.Counter.NOT_HANDLED); // the other port's kind
                } else if (!peers.forward(
                        route(), nas, appView, code, at, length, counters, port == RadsecAgent.ACCOUNTING_PORT)) {
                    paused = true; // keep it: offered again by resumeDispatch, the socket unread meanwhile
                    counters.increment(RadsecAgent.Counter.PAUSED);
                    break;
                }
                in.position(at + length);
            }
        } finally {
            in.compact();
        }
    }
}

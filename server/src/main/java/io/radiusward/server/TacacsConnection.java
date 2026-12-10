/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsPacket;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import javax.net.ssl.SSLEngine;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * One TACACS+ connection of the {@link TacacsAgent}, over TLS (RFC 9887) or plain TCP (RFC 8907): the TACACS+ packets
 * found in the stream, each handed to the agent whole; the socket and TLS are {@link StreamPeer}'s. Used on the agent's
 * thread only.
 */
final class TacacsConnection extends StreamPeer {

    /** Room for most packets before the input grows, once, for a longer one (up to {@code tacacs.max.body}). */
    private static final int INITIAL_PACKET_ROOM = 4096;

    /** Single-connection mode (RFC 8907 §4.3), settled by the device's first packet. */
    static final int SINGLE_UNKNOWN = 0;

    static final int SINGLE_YES = 1;
    static final int SINGLE_NO = 2;

    /** The TLS handshake of a connection is done: the agent binds it to its device. */
    interface Handshakes {
        void established(TacacsConnection c) throws IOException;
    }

    /** A whole TACACS+ packet, header and body, at {@code offset} of {@code buffer}. */
    interface Packets {
        void packet(TacacsConnection c, UnsafeBuffer buffer, int offset, int length) throws IOException;
    }

    final int index;
    final int generation;
    /** The agent's counters this connection counts in: TLS's or plain TACACS+'s. */
    final EnumCounters<TacacsAgent.Counter> counters;

    /** The device's index once known: after the handshake over TLS, when accepted over plain TCP; -1 before. */
    int device = -1;

    int single = SINGLE_UNKNOWN;

    /** Its authentication sessions: waiting for the user, or with the workers. */
    final TacacsSessions sessions;

    /** Its session is over and single-connection mode was not agreed: closed once its reply is written. */
    boolean closing;

    private final int maxPacket;
    private final Handshakes handshakes;
    private final Packets packets;
    private final UnsafeBuffer appView;

    TacacsConnection(
            int index,
            int generation,
            SocketChannel channel,
            SSLEngine engine,
            long now,
            int maxBody,
            int sessions,
            EnumCounters<TacacsAgent.Counter> counters,
            Handshakes handshakes,
            Packets packets,
            HandshakeTasks tasks)
            throws IOException {
        super(channel, engine, now, tasks, INITIAL_PACKET_ROOM, INITIAL_PACKET_ROOM);
        this.index = index;
        this.generation = generation;
        this.maxPacket = Tacacs.HEADER_LENGTH + maxBody;
        this.sessions = new TacacsSessions(sessions);
        this.counters = counters;
        this.handshakes = handshakes;
        this.packets = packets;
        this.appView = new UnsafeBuffer(appIn);
    }

    boolean tls() {
        return engine != null;
    }

    /**
     * Reads what arrived and acts on it: handshake steps, then packets to the agent; then writes what that produced.
     *
     * @return {@code false} if the peer closed the connection
     * @throws IOException on a broken connection, a failed handshake or a malformed packet (close)
     */
    boolean read(long now) throws IOException {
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
        return closing;
    }

    @Override
    void handshakePoolFull() {
        counters.increment(TacacsAgent.Counter.HANDSHAKE_POOL_FULL);
    }

    @Override
    public boolean deliver() throws IOException {
        dispatch();
        return true;
    }

    @Override
    public void finished() throws IOException {
        if (device < 0) {
            handshakes.established(this);
        }
    }

    /** Whole TACACS+ packets from the plaintext, each to the agent; the input grown for a longer one on its way. */
    private void dispatch() throws IOException {
        ByteBuffer in = appIn;
        int waiting = 0; // the length of a packet not all here yet
        in.flip();
        try {
            while (!closing && in.remaining() >= Tacacs.HEADER_LENGTH) {
                if (device < 0) {
                    counters.increment(TacacsAgent.Counter.MALFORMED);
                    throw new IOException("TACACS+ packet before the device is known");
                }
                int at = in.position();
                long length = TacacsPacket.packetLength(appView, at, in.remaining());
                if (length > maxPacket) {
                    counters.increment(TacacsAgent.Counter.TOO_LONG);
                    throw new IOException("TACACS+ packet longer than tacacs.max.body");
                }
                if (in.remaining() < length) {
                    waiting = (int) length;
                    break;
                }
                packets.packet(this, appView, at, (int) length);
                in.position(at + (int) length);
            }
        } finally {
            in.compact();
        }
        if (waiting > 0 && appIn.capacity() < waiting + engineRoom()) {
            appIn = SslEngines.grow(appIn, waiting + engineRoom() - appIn.capacity());
            appView.wrap(appIn);
        }
    }
}

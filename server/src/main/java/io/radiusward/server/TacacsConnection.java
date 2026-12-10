/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsPacket;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.SocketChannel;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * One TACACS+ connection of the {@link TacacsAgent}, over TLS (RFC 9887) or plain TCP (RFC 8907): what was read, the
 * TLS handshake and record layer, the TACACS+ packets found in the stream (each handed to the agent whole), and what
 * waits to be written. Used on the agent's thread only.
 */
final class TacacsConnection implements EngineLoop.Stream {

    /** Output a peer may leave unread before the connection is dropped. */
    private static final int MAX_PENDING_OUTPUT = 1 << 20;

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
    final SocketChannel channel;
    final SSLEngine engine;
    final InetSocketAddress remote;
    final long openedAt;
    final long acceptedAt = System.currentTimeMillis(); // to compare with the TLS session's creation time
    /** The agent's counters this connection counts in: TLS's or plain TACACS+'s. */
    final EnumCounters<TacacsAgent.Counter> counters;

    SelectionKey key;
    long lastActivity;
    /** The device's index once known: after the handshake over TLS, when accepted over plain TCP; -1 before. */
    int device = -1;

    int single = SINGLE_UNKNOWN;

    /** Its session is over and single-connection mode was not agreed: closed once its reply is written. */
    boolean closing;

    /** Its TLS handshake tasks run on {@link #tasks}: neither read nor driven until {@link #resume}. */
    boolean tasksPending;

    private final int maxPacket;
    private final Handshakes handshakes;
    private final Packets packets;
    private final HandshakeTasks tasks;
    private ByteBuffer appIn;
    private final UnsafeBuffer appView;
    private ByteBuffer netIn;
    private ByteBuffer netOut;

    TacacsConnection(
            int index,
            int generation,
            SocketChannel channel,
            SSLEngine engine,
            long now,
            int maxBody,
            EnumCounters<TacacsAgent.Counter> counters,
            Handshakes handshakes,
            Packets packets,
            HandshakeTasks tasks)
            throws IOException {
        this.index = index;
        this.generation = generation;
        this.channel = channel;
        this.engine = engine;
        this.maxPacket = Tacacs.HEADER_LENGTH + maxBody;
        this.counters = counters;
        this.handshakes = handshakes;
        this.packets = packets;
        this.tasks = tasks;
        this.remote = (InetSocketAddress) channel.getRemoteAddress();
        this.openedAt = now;
        this.lastActivity = now;
        int packetSize =
                engine == null ? INITIAL_PACKET_ROOM : engine.getSession().getPacketBufferSize();
        netIn = ByteBuffer.allocate(packetSize);
        appIn = ByteBuffer.allocate(reserve() + INITIAL_PACKET_ROOM);
        appView = new UnsafeBuffer(appIn);
        netOut = ByteBuffer.allocate(packetSize * 2);
    }

    /** Room the engine needs free in the plaintext to unwrap one more record; none without TLS. */
    private int reserve() {
        return engine == null ? 0 : engine.getSession().getApplicationBufferSize();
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
        if (tasksPending) {
            return true; // not asked for reads meanwhile; what is unread stays on the socket
        }
        if (!netIn.hasRemaining()) {
            netIn = SslEngines.grow(netIn, engine.getSession().getPacketBufferSize());
        }
        if (channel.read(netIn) < 0) {
            return false;
        }
        lastActivity = now;
        return driveAndFlush();
    }

    /** Drives the engine over what was read, then writes what that produced; {@code false} if the peer closed TLS. */
    private boolean driveAndFlush() throws IOException {
        netIn.flip();
        boolean open;
        try {
            open = EngineLoop.unwrap(this, netIn, appIn);
        } finally {
            netIn.compact();
        }
        if (open) {
            flush();
        }
        return open;
    }

    /**
     * Its handshake tasks are done: drives the engine on over what was read before, then writes what that produced.
     *
     * @return {@code false} if the peer closed TLS
     */
    boolean resume(long now) throws IOException {
        tasksPending = false;
        lastActivity = now;
        return driveAndFlush();
    }

    @Override
    public SSLEngine engine() {
        return engine;
    }

    @Override
    public boolean open() {
        return channel.isOpen();
    }

    /** Certificate checks; OCSP may wait for its timeout (ADR 0033): never on the agent's thread. */
    @Override
    public boolean handshakeTasks(ByteBuffer in) throws IOException {
        if (!tasks.submit(engine, this)) {
            counters.increment(TacacsAgent.Counter.HANDSHAKE_POOL_FULL);
            throw new SSLException("handshake pool full");
        }
        tasksPending = true;
        return false; // what is unread stays in netIn until resume
    }

    @Override
    public boolean deliver() throws IOException {
        dispatch();
        return true;
    }

    @Override
    public ByteBuffer output(int need) throws IOException {
        netOut = SslEngines.room(netOut, need, MAX_PENDING_OUTPUT, "peer does not read its replies");
        return netOut;
    }

    @Override
    public void wrap(ByteBuffer plain) throws IOException {
        EngineLoop.wrap(this, plain);
    }

    @Override
    public void finished() throws IOException {
        if (device < 0) {
            handshakes.established(this);
        }
    }

    /** Encrypts {@code plain} into the output; plain TACACS+ copies it, obfuscated already. Then {@link #flush}. */
    void send(ByteBuffer plain) throws IOException {
        if (engine == null) {
            output(plain.remaining()).put(plain);
            return;
        }
        EngineLoop.wrap(this, plain);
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
        if (waiting > 0 && appIn.capacity() < waiting + reserve()) {
            appIn = SslEngines.grow(appIn, waiting + reserve() - appIn.capacity());
            appView.wrap(appIn);
        }
    }

    /** Writes what waits; asks to be told when the socket takes more, if some is left. */
    void flush() throws IOException {
        netOut.flip();
        try {
            channel.write(netOut);
        } finally {
            netOut.compact();
        }
        if (key.isValid()) {
            int ops = tasksPending || closing ? 0 : SelectionKey.OP_READ;
            key.interestOps(netOut.position() > 0 ? ops | SelectionKey.OP_WRITE : ops);
        }
    }

    /** Everything written: a closing connection may go. */
    boolean drained() {
        return netOut.position() == 0;
    }

    /** Closes the connection: TLS's close_notify first, best effort, then the socket. */
    void shut() throws IOException {
        try {
            if (engine != null) {
                engine.closeOutbound();
                netOut.clear();
                engine.wrap(EngineLoop.EMPTY, netOut);
                netOut.flip();
                channel.write(netOut);
            }
        } catch (IOException | RuntimeException e) {
            // closing anyway
        }
        key.cancel();
        channel.close();
    }
}

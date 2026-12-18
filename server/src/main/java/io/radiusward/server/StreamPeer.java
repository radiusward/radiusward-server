/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.SocketChannel;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;

/**
 * What a server's stream connection does alike whatever it carries, RADIUS ({@link StreamConnection}) or TACACS+
 * ({@link TacacsConnection}): the socket, TLS's record layer and handshake with its tasks on the handshake threads,
 * the output a peer may leave unread, and closing. A subclass says what becomes of the plaintext and when reading is
 * held back. Used on its agent's thread only.
 */
abstract class StreamPeer implements EngineLoop.Stream {

    /** Output a peer may leave unread before the connection is dropped. */
    private static final int MAX_PENDING_OUTPUT = 1 << 20;

    final SocketChannel channel;
    /** {@code null} for a plain TCP connection. */
    final SSLEngine engine;

    final InetSocketAddress remote;
    final long openedAt;
    final long acceptedAt = System.currentTimeMillis(); // to compare with the TLS session's creation time

    SelectionKey key;
    long lastActivity;

    /** Its TLS handshake tasks run on the handshake threads: neither read nor driven until {@link #resume}. */
    boolean tasksPending;

    /** The plaintext: what was read over plain TCP, or what the engine decrypted. */
    ByteBuffer appIn;

    private final HandshakeTasks tasks;
    private ByteBuffer netIn;
    private ByteBuffer netOut;

    /**
     * @param plainPacket the buffer size of a plain TCP connection's input and output
     * @param appRoom room in the plaintext beyond what the engine needs to unwrap a record
     */
    StreamPeer(SocketChannel channel, SSLEngine engine, long now, HandshakeTasks tasks, int plainPacket, int appRoom)
            throws IOException {
        this.channel = channel;
        this.engine = engine;
        this.tasks = tasks;
        this.remote = (InetSocketAddress) channel.getRemoteAddress();
        this.openedAt = now;
        this.lastActivity = now;
        int packetSize = engine == null ? plainPacket : engine.getSession().getPacketBufferSize();
        netIn = ByteBuffer.allocate(packetSize);
        appIn = ByteBuffer.allocate(engineRoom() + appRoom);
        netOut = ByteBuffer.allocate(packetSize * 2);
    }

    /** Room the engine needs free in the plaintext to unwrap one more record; none without TLS. */
    final int engineRoom() {
        return engine == null ? 0 : engine.getSession().getApplicationBufferSize();
    }

    /** Whether reading waits for the subclass (a full receiver, a closing connection). */
    abstract boolean holdReads();

    /** Every handshake thread is busy and their queue full: counted by the subclass, the connection then closed. */
    abstract void handshakePoolFull();

    /** Whole packets from the plaintext, each to the agent; the input grown or the connection paused as needed. */
    abstract void dispatch() throws IOException;

    /**
     * Reads what arrived and acts on it: handshake steps, then packets to the agent; then writes what that produced.
     * Nothing while reads are held ({@link #holdReads}): what is unread stays on the socket.
     *
     * @return {@code false} if the peer closed the connection
     * @throws IOException on a broken connection, a failed handshake or a malformed packet (close)
     */
    final boolean read(long now) throws IOException {
        if (holdReads()) {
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

    /**
     * Reads TLS records and drives the engine over them, then writes what that produced.
     *
     * @return {@code false} if the peer closed the connection
     */
    final boolean readTls(long now) throws IOException {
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
    final boolean driveAndFlush() throws IOException {
        boolean open = drive();
        if (open) {
            flush();
        }
        return open;
    }

    /** Drives the engine over what was read; {@code false} if the peer closed TLS. */
    final boolean drive() throws IOException {
        netIn.flip();
        try {
            return EngineLoop.unwrap(this, netIn, appIn);
        } finally {
            netIn.compact();
        }
    }

    /**
     * Its handshake tasks are done: drives the engine on over what was read before, then writes what that produced.
     *
     * @return {@code false} if the peer closed TLS
     */
    final boolean resume(long now) throws IOException {
        tasksPending = false;
        lastActivity = now;
        return driveAndFlush();
    }

    @Override
    public final SSLEngine engine() {
        return engine;
    }

    @Override
    public final boolean open() {
        return channel.isOpen();
    }

    /** Certificate checks; OCSP may wait for its timeout (ADR 0033): never on the agent's thread. */
    @Override
    public final boolean handshakeTasks(ByteBuffer in) throws IOException {
        if (!tasks.submit(engine, this)) {
            handshakePoolFull();
            throw new SSLException("handshake pool full");
        }
        tasksPending = true;
        return false; // what is unread stays in netIn until resume
    }

    @Override
    public final ByteBuffer output(int need) throws IOException {
        netOut = SslEngines.room(netOut, need, MAX_PENDING_OUTPUT, "peer does not read its replies");
        return netOut;
    }

    @Override
    public final void wrap(ByteBuffer plain) throws IOException {
        EngineLoop.wrap(this, plain);
    }

    /** Encrypts {@code plain} (or a handshake message) into the output; plain TCP copies it. Then {@link #flush}. */
    final void send(ByteBuffer plain) throws IOException {
        if (engine == null) {
            output(plain.remaining()).put(plain);
            return;
        }
        EngineLoop.wrap(this, plain);
    }

    /** Writes what waits; asks to be told when the socket takes more, if some is left. */
    final void flush() throws IOException {
        netOut.flip();
        try {
            channel.write(netOut);
        } finally {
            netOut.compact();
        }
        if (key.isValid()) {
            int ops = tasksPending || holdReads() ? 0 : SelectionKey.OP_READ;
            key.interestOps(netOut.position() > 0 ? ops | SelectionKey.OP_WRITE : ops);
        }
    }

    /** Everything written. */
    final boolean drained() {
        return netOut.position() == 0;
    }

    /**
     * Closes the connection: TLS's close_notify first, best effort, then the socket. Not while its handshake tasks
     * run on a handshake thread: a task holds the engine's lock for as long as it takes (an OCSP or CRL answer), and
     * closing the engine here would hold up the agent, and every other connection with it, for that long. A handshake
     * that has not finished has no one to notify anyway.
     */
    final void shut() throws IOException {
        try {
            if (engine != null && !tasksPending) {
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

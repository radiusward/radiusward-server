/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ByteChannel;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectableChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.util.ArrayDeque;
import java.util.function.IntFunction;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;

/**
 * One long-lived link to one server, as a NAS keeps it: a stream, plain TCP (RFC 6613) or RadSec, TLS over TCP
 * (RFC 6614), or a DTLS association over UDP (RFC 7360), on the load generator's selector. 256 identifiers of its own;
 * RADIUS packets framed by their length field (DTLS: one per record and datagram). Requests written while it connects
 * or shakes hands wait, and go out once it is open.
 */
final class StreamLink<R> {

    /** A RADIUS packet read from the stream: {@code length} bytes from {@code buffer}'s position. */
    interface Packets {
        void packet(StreamLink<?> link, ByteBuffer buffer, int length) throws IOException;
    }

    enum State {
        CONNECTING,
        HANDSHAKING,
        OPEN,
        CLOSED
    }

    final int server;
    final R[] inFlight;
    final ArrayDeque<Integer> freeIds = new ArrayDeque<>();

    private final InetSocketAddress address;
    private final SSLContext tls;
    /** A DTLS association instead of a stream. */
    private final boolean datagram;

    private SelectableChannel selectable;
    private ByteChannel channel;
    private SelectionKey key;
    private SSLEngine engine;
    private State state = State.CLOSED;
    /** Bytes from the network, before TLS (plain TCP: the packets themselves). */
    private ByteBuffer netIn;
    /** Bytes for the network, after TLS. */
    private ByteBuffer netOut;
    /** Decrypted bytes, not yet a whole packet. */
    private ByteBuffer appIn;
    /** Requests written before the stream was open. */
    private final ArrayDeque<byte[]> waiting = new ArrayDeque<>();

    private long openedNanos;
    private long connectedNanos;

    /** When to connect again after the server dropped the stream, 0 while none is due. */
    long reconnectAtNanos;
    /** The pause before the next reconnect: doubles while the server keeps dropping the stream, reset by an answer. */
    long backoffNanos = RequestPorts.RECONNECT_MIN_NANOS;

    StreamLink(int server, InetSocketAddress address, SSLContext tls, IntFunction<R[]> array) {
        this(server, address, tls, false, array);
    }

    StreamLink(int server, InetSocketAddress address, SSLContext tls, boolean datagram, IntFunction<R[]> array) {
        if (datagram && tls == null) {
            throw new IllegalArgumentException("DTLS needs a TLS context");
        }
        this.server = server;
        this.address = address;
        this.tls = tls;
        this.datagram = datagram;
        this.inFlight = array.apply(RequestPort.IDS);
        for (int i = 0; i < RequestPort.IDS; i++) {
            freeIds.add(i);
        }
    }

    State state() {
        return state;
    }

    /** When the stream last became open (System.nanoTime), 0 before. */
    long openedNanos() {
        return openedNanos;
    }

    boolean datagram() {
        return datagram;
    }

    /** When the last connect began (System.nanoTime): a handshake that takes too long is begun again. */
    long connectedNanos() {
        return connectedNanos;
    }

    /** Connects, without waiting: the selector finishes it. */
    void connect(Selector selector) throws IOException {
        connectedNanos = System.nanoTime();
        int packet = tls == null ? 64 * 1024 : 0;
        if (tls != null) {
            engine = tls.createSSLEngine(address.getHostString(), address.getPort());
            engine.setUseClientMode(true);
            packet = engine.getSession().getPacketBufferSize();
        }
        netIn = ByteBuffer.allocate(Math.max(packet, 64 * 1024));
        netOut = ByteBuffer.allocate(Math.max(packet, 64 * 1024) * 2);
        appIn = ByteBuffer.allocate(64 * 1024);
        state = State.CONNECTING;
        if (datagram) {
            DatagramChannel udp = DatagramChannel.open();
            selectable = udp;
            channel = udp;
            udp.configureBlocking(false);
            udp.connect(address); // a connected socket: only this server's datagrams, read and write without address
            key = udp.register(selector, SelectionKey.OP_READ, this);
            connected();
            return;
        }
        SocketChannel tcp = SocketChannel.open();
        selectable = tcp;
        channel = tcp;
        tcp.configureBlocking(false);
        tcp.socket().setTcpNoDelay(true);
        if (tcp.connect(address)) {
            key = tcp.register(selector, SelectionKey.OP_READ, this);
            connected();
        } else {
            key = tcp.register(selector, SelectionKey.OP_CONNECT, this);
        }
    }

    /** Closes the stream; requests in flight stay, to be sent again once it is open (a NAS's resend). */
    void close() {
        state = State.CLOSED;
        if (key != null) {
            key.cancel();
        }
        if (channel != null) {
            try {
                channel.close();
            } catch (IOException ignored) {
                // closing a connection the load generator gives up on anyway
            }
        }
        waiting.clear();
    }

    /** The bytes of a request: written now if open, otherwise when it opens. */
    void write(byte[] packet) throws IOException {
        if (state != State.OPEN) {
            waiting.add(packet);
            return;
        }
        put(ByteBuffer.wrap(packet));
        flush();
    }

    /** The selector says the stream is ready: connected, readable or writable. */
    void ready(Packets packets) throws IOException {
        if (!key.isValid()) {
            return;
        }
        if (key.isConnectable()) {
            if (!((SocketChannel) selectable).finishConnect()) {
                return;
            }
            key.interestOps(SelectionKey.OP_READ);
            connected();
        }
        if (key.isValid() && key.isWritable()) {
            flush();
        }
        if (key.isValid() && key.isReadable()) {
            read(packets);
        }
    }

    private void connected() throws IOException {
        if (engine == null) {
            opened();
            return;
        }
        state = State.HANDSHAKING;
        engine.beginHandshake();
        handshake();
    }

    private void opened() throws IOException {
        state = State.OPEN;
        openedNanos = System.nanoTime();
        while (!waiting.isEmpty()) {
            put(ByteBuffer.wrap(waiting.poll()));
            if (datagram) {
                flush(); // one record per datagram
            }
        }
        flush();
    }

    /** Drives the TLS handshake as far as the bytes at hand allow. */
    private void handshake() throws IOException {
        while (state == State.HANDSHAKING) {
            switch (engine.getHandshakeStatus()) {
                case NEED_TASK -> {
                    Runnable task;
                    while ((task = engine.getDelegatedTask()) != null) {
                        task.run(); // a load generator may wait here; the server under test may not
                    }
                }
                case NEED_WRAP -> {
                    SSLEngineResult r = engine.wrap(ByteBuffer.allocate(0), netOut);
                    flush();
                    if (r.getStatus() == SSLEngineResult.Status.CLOSED) {
                        throw new SSLException("the server closed the TLS session during the handshake");
                    }
                }
                case NEED_UNWRAP, NEED_UNWRAP_AGAIN -> {
                    if (datagram
                            && engine.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NEED_UNWRAP
                            && netIn.position() == 0) {
                        return; // the next datagram first (a DTLS engine reports no underflow on nothing)
                    }
                    netIn.flip();
                    SSLEngineResult r = engine.unwrap(netIn, appIn);
                    netIn.compact();
                    if (r.getStatus() == SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                        return; // more bytes from the network first
                    }
                    if (r.getStatus() == SSLEngineResult.Status.CLOSED) {
                        throw new SSLException("the server closed the TLS session during the handshake");
                    }
                }
                case FINISHED, NOT_HANDSHAKING -> opened();
            }
        }
    }

    private void read(Packets packets) throws IOException {
        if (datagram) {
            // every datagram waiting, each a whole number of records
            while (state != State.CLOSED && channel.read(netIn) > 0) {
                received(packets);
            }
            return;
        }
        int n = channel.read(netIn);
        if (n < 0) {
            throw new IOException("the server closed the connection");
        }
        received(packets);
    }

    private void received(Packets packets) throws IOException {
        if (state == State.HANDSHAKING) {
            handshake();
            if (state != State.OPEN) {
                return;
            }
        }
        if (engine == null) {
            netIn.flip();
            appIn.put(netIn);
            netIn.clear();
        } else {
            netIn.flip();
            while (netIn.hasRemaining()) {
                SSLEngineResult r = engine.unwrap(netIn, appIn);
                if (r.getStatus() == SSLEngineResult.Status.BUFFER_UNDERFLOW
                        || r.getStatus() == SSLEngineResult.Status.CLOSED) {
                    break;
                }
                if (r.getStatus() == SSLEngineResult.Status.BUFFER_OVERFLOW) {
                    deliver(packets); // make room for the rest
                }
            }
            netIn.compact();
        }
        deliver(packets);
    }

    /** Hands over every whole packet read so far (RADIUS length: octets 3 and 4). */
    private void deliver(Packets packets) throws IOException {
        appIn.flip();
        while (appIn.remaining() >= 4) {
            int length = ((appIn.get(appIn.position() + 2) & 0xFF) << 8) | (appIn.get(appIn.position() + 3) & 0xFF);
            if (length < 20 || length > 4096) {
                throw new IOException("a RADIUS packet of length " + length + " from " + address);
            }
            if (appIn.remaining() < length) {
                break;
            }
            packets.packet(this, appIn, length);
            appIn.position(appIn.position() + length);
        }
        appIn.compact();
    }

    private void put(ByteBuffer packet) throws IOException {
        if (engine == null) {
            netOut.put(packet);
            return;
        }
        while (packet.hasRemaining()) {
            SSLEngineResult r = engine.wrap(packet, netOut);
            if (r.getStatus() == SSLEngineResult.Status.BUFFER_OVERFLOW) {
                flush();
                if (netOut.remaining() < engine.getSession().getPacketBufferSize()) {
                    throw new IOException("the server does not read its connection from " + address);
                }
            } else if (r.getStatus() == SSLEngineResult.Status.CLOSED) {
                throw new SSLException("the TLS session to " + address + " is closed");
            }
        }
    }

    /** Writes what is buffered; asks the selector to say when the rest may go. */
    private void flush() throws IOException {
        netOut.flip();
        if (datagram) {
            // one datagram: sent whole or, with the socket buffer full, not at all (the request is sent again later)
            if (netOut.hasRemaining()) {
                channel.write(netOut);
            }
            netOut.clear();
            return;
        }
        channel.write(netOut);
        boolean more = netOut.hasRemaining();
        netOut.compact();
        if (key.isValid()) {
            key.interestOps(more ? SelectionKey.OP_READ | SelectionKey.OP_WRITE : SelectionKey.OP_READ);
        }
    }
}

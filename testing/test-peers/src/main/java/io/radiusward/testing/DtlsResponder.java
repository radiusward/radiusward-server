/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import io.radiusward.radius.codec.AccountingResponses;
import io.radiusward.radius.codec.DecodeStatus;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusPacket;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketAddress;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * A minimal RADIUS server over DTLS 1.2 on 127.0.0.1 (RFC 7360): one association per client address and port, client
 * certificates required, every authentic Accounting-Request answered in a record of its own. It can leave every
 * {@code dropEvery}-th request unanswered, as a datagram lost on the way, to see the client send it again.
 */
public final class DtlsResponder implements AutoCloseable {

    private final DatagramSocket socket;
    private final SSLContext tls;
    private final byte[] secret;
    private final int dropEvery;
    private final Map<SocketAddress, SSLEngine> associations = new HashMap<>();
    private final Thread thread;
    public final AtomicInteger handshakes = new AtomicInteger();
    public final AtomicInteger received = new AtomicInteger();

    private final RadiusPacket packet = new RadiusPacket();
    private final RadiusAuthenticator authenticator = new RadiusAuthenticator();
    private final AccountingResponses responses = new AccountingResponses(new RadiusAuthenticator());
    private final byte[] answerBytes = new byte[4096];
    private final ByteBuffer net = ByteBuffer.allocate(64 * 1024);
    private final ByteBuffer app = ByteBuffer.allocate(64 * 1024);
    private final ByteBuffer empty = ByteBuffer.allocate(0);

    /** @param dropEvery leave every n-th request unanswered (0: answer all) */
    public DtlsResponder(byte[] secret, SSLContext tls, int dropEvery) throws IOException {
        this.secret = secret;
        this.tls = tls;
        this.dropEvery = dropEvery;
        socket = new DatagramSocket(0, InetAddress.getLoopbackAddress());
        thread = new Thread(this::serve, "dtls-responder");
        thread.setDaemon(true);
        thread.start();
    }

    public String address() {
        return "127.0.0.1:" + socket.getLocalPort();
    }

    private void serve() {
        byte[] in = new byte[64 * 1024];
        DatagramPacket datagram = new DatagramPacket(in, in.length);
        try {
            while (!socket.isClosed()) {
                datagram.setLength(in.length);
                socket.receive(datagram);
                SocketAddress from = datagram.getSocketAddress();
                SSLEngine engine = associations.computeIfAbsent(from, this::association);
                try {
                    process(engine, from, ByteBuffer.wrap(in, 0, datagram.getLength()));
                } catch (IOException | RuntimeException e) {
                    associations.remove(from); // a broken association: the client begins again
                }
            }
        } catch (SocketException e) {
            // closed
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private SSLEngine association(SocketAddress from) {
        SSLEngine engine = tls.createSSLEngine();
        engine.setUseClientMode(false);
        engine.setNeedClientAuth(true);
        handshakes.incrementAndGet();
        return engine;
    }

    /** Drives the association with one datagram: handshake records, or RADIUS packets to answer. */
    private void process(SSLEngine engine, SocketAddress from, ByteBuffer in) throws IOException {
        while (true) {
            SSLEngineResult.HandshakeStatus hs = engine.getHandshakeStatus();
            switch (hs) {
                case NEED_TASK -> {
                    Runnable task;
                    while ((task = engine.getDelegatedTask()) != null) {
                        task.run();
                    }
                }
                case NEED_WRAP -> send(engine, from, empty);
                case NEED_UNWRAP_AGAIN -> unwrap(engine, from, in);
                default -> { // NEED_UNWRAP, NOT_HANDSHAKING, FINISHED: the datagram's records
                    if (!in.hasRemaining()) {
                        return;
                    }
                    if (unwrap(engine, from, in) != SSLEngineResult.Status.OK) {
                        return;
                    }
                }
            }
        }
    }

    private SSLEngineResult.Status unwrap(SSLEngine engine, SocketAddress from, ByteBuffer in) throws IOException {
        app.clear();
        SSLEngineResult r = engine.unwrap(in, app);
        if (r.getStatus() == SSLEngineResult.Status.CLOSED) {
            associations.remove(from);
        } else if (app.position() > 0) {
            answer(engine, from, app.array(), app.position());
        }
        return r.getStatus();
    }

    private void answer(SSLEngine engine, SocketAddress from, byte[] data, int length) throws IOException {
        int n = received.incrementAndGet();
        if (dropEvery > 0 && n % dropEvery == 0) {
            return; // lost on the way
        }
        if (packet.wrap(new UnsafeBuffer(data, 0, length), 0, length) != DecodeStatus.OK
                || !authenticator.verifyAccountingRequest(packet, secret)) {
            return;
        }
        int size = responses.encode(packet, new UnsafeBuffer(answerBytes), 0, secret, packet.hasMessageAuthenticator());
        send(engine, from, ByteBuffer.wrap(answerBytes, 0, size));
    }

    /** One record (a handshake flight's part, or one RADIUS packet) in one datagram. */
    private void send(SSLEngine engine, SocketAddress from, ByteBuffer plain) throws IOException {
        net.clear();
        engine.wrap(plain, net);
        if (net.position() > 0) {
            socket.send(new DatagramPacket(net.array(), 0, net.position(), from));
        }
    }

    @Override
    public void close() {
        socket.close();
    }
}

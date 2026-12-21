/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import io.radiusward.radius.codec.AccountingResponses;
import io.radiusward.radius.codec.DecodeStatus;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusPacket;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * A minimal RADIUS server over a stream on 127.0.0.1: plain TCP, or TLS with client certificates required (RadSec).
 * Answers every authentic Accounting-Request; can drop a connection after some packets, as a server that restarts.
 */
public final class StreamResponder implements AutoCloseable {

    private final ServerSocket server;
    private final byte[] secret;
    private final int closeAfter;
    private final int maxOpen;
    private final AtomicInteger open = new AtomicInteger();
    private final Thread acceptor;
    private final List<Socket> sockets = new CopyOnWriteArrayList<>();
    public final AtomicInteger connections = new AtomicInteger();
    public final AtomicInteger received = new AtomicInteger();
    /** The authentic Accounting-Requests, as they arrived. */
    public final List<byte[]> packets = new CopyOnWriteArrayList<>();
    /** Connections closed right after accepting: more were open than {@code maxOpen}. */
    public final AtomicInteger refused = new AtomicInteger();
    /** Keep requests but answer none: a server that hangs before it dies. */
    public final java.util.concurrent.atomic.AtomicBoolean silent = new java.util.concurrent.atomic.AtomicBoolean();

    /**
     * @param tls the server's TLS context, {@code null} for plain TCP
     * @param closeAfter close the first connection after this many packets (0: never)
     */
    public StreamResponder(byte[] secret, SSLContext tls, int closeAfter) throws IOException {
        this(secret, tls, closeAfter, Integer.MAX_VALUE);
    }

    /**
     * @param maxOpen connections served at once; a further one is closed right after accepting, as a RADIUS server at
     *     its connection limit does
     */
    public StreamResponder(byte[] secret, SSLContext tls, int closeAfter, int maxOpen) throws IOException {
        this.secret = secret;
        this.closeAfter = closeAfter;
        this.maxOpen = maxOpen;
        InetAddress loopback = InetAddress.getLoopbackAddress();
        if (tls == null) {
            server = new ServerSocket(0, 50, loopback);
        } else {
            SSLServerSocket s = (SSLServerSocket) tls.getServerSocketFactory().createServerSocket(0, 50, loopback);
            s.setNeedClientAuth(true);
            server = s;
        }
        acceptor = new Thread(this::accept, "stream-responder");
        acceptor.setDaemon(true);
        acceptor.start();
    }

    /** Connections open now: a client that closed its connection is no longer counted. */
    public int openConnections() {
        return open.get();
    }

    public String address() {
        return "127.0.0.1:" + server.getLocalPort();
    }

    private void accept() {
        try {
            while (!server.isClosed()) {
                Socket socket = server.accept();
                int n = connections.incrementAndGet();
                if (open.get() >= maxOpen) {
                    refused.incrementAndGet();
                    socket.close();
                    continue;
                }
                open.incrementAndGet();
                sockets.add(socket);
                Thread t = new Thread(() -> serve(socket, n == 1 ? closeAfter : 0), "stream-responder-" + n);
                t.setDaemon(true);
                t.start();
            }
        } catch (IOException e) {
            // closed
        }
    }

    private void serve(Socket socket, int closeAfter) {
        RadiusPacket packet = new RadiusPacket();
        AccountingResponses responses = new AccountingResponses(new RadiusAuthenticator());
        RadiusAuthenticator authenticator = new RadiusAuthenticator();
        byte[] outBytes = new byte[4096];
        UnsafeBuffer out = new UnsafeBuffer(outBytes);
        int served = 0;
        try (socket) {
            DataInputStream in = new DataInputStream(socket.getInputStream());
            OutputStream os = socket.getOutputStream();
            while (true) {
                byte[] header = new byte[4];
                in.readFully(header);
                int length = ((header[2] & 0xFF) << 8) | (header[3] & 0xFF);
                byte[] data = new byte[length];
                System.arraycopy(header, 0, data, 0, 4);
                in.readFully(data, 4, length - 4);
                received.incrementAndGet();
                if (packet.wrap(new UnsafeBuffer(data), 0, length) == DecodeStatus.OK
                        && authenticator.verifyAccountingRequest(packet, secret)) {
                    packets.add(data);
                    if (silent.get()) {
                        continue;
                    }
                    int n = responses.encode(packet, out, 0, secret, packet.hasMessageAuthenticator());
                    os.write(outBytes, 0, n);
                    os.flush();
                }
                if (closeAfter > 0 && ++served >= closeAfter) {
                    return; // the connection drops; the client connects again
                }
            }
        } catch (EOFException e) {
            // the client closed the connection
        } catch (IOException e) {
            // closed
        } finally {
            open.decrementAndGet();
        }
    }

    @Override
    public void close() throws IOException {
        server.close();
        for (Socket s : sockets) {
            s.close();
        }
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.time.Duration;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;

/**
 * Sends one request over a fresh stream connection, plain TCP (RFC 6613) or RadSec, TLS over TCP (RFC 6614), and waits
 * for the response with its identifier. A stream is reliable, so nothing is sent twice: a RADIUS client retransmits
 * only on a new connection (RFC 6613 §2.6.1), and this one gives up after the timeout instead.
 */
final class StreamExchange {

    private StreamExchange() {}

    /**
     * @param tls the client's TLS context for RadSec, {@code null} for plain TCP
     * @return the response, or {@code null} if none came within the timeout (or the server closed the connection)
     */
    static UdpExchange.Result send(InetSocketAddress server, byte[] request, Duration timeout, SSLContext tls)
            throws IOException {
        long start = System.nanoTime();
        int millis = (int) Math.max(1, timeout.toMillis());
        try (Socket socket = connect(server, millis, tls)) {
            socket.setSoTimeout(millis);
            socket.setTcpNoDelay(true);
            OutputStream out = socket.getOutputStream();
            out.write(request);
            out.flush();
            DataInputStream in = new DataInputStream(socket.getInputStream());
            int identifier = request[1] & 0xFF;
            long deadline = start + timeout.toNanos();
            while (true) {
                byte[] header = new byte[4];
                in.readFully(header);
                int length = ((header[2] & 0xFF) << 8) | (header[3] & 0xFF);
                if (length < 20 || length > 4096) {
                    throw new IOException("the server sent a packet of length " + length);
                }
                byte[] response = new byte[length];
                System.arraycopy(header, 0, response, 0, 4);
                in.readFully(response, 4, length - 4);
                if ((response[1] & 0xFF) == identifier) {
                    return new UdpExchange.Result(response, 1, Duration.ofNanos(System.nanoTime() - start));
                }
                long left = deadline - System.nanoTime();
                if (left <= 0) {
                    return null;
                }
                socket.setSoTimeout((int) Math.max(1, left / 1_000_000)); // another identifier: keep the deadline
            }
        } catch (SocketTimeoutException | EOFException e) {
            return null;
        }
    }

    /** A connected socket, TLS with its handshake done; nothing left open when connecting or the handshake fails. */
    private static Socket connect(InetSocketAddress server, int millis, SSLContext tls) throws IOException {
        Socket plain = new Socket();
        try {
            plain.connect(server, millis);
            if (tls == null) {
                return plain;
            }
            SSLSocket socket = (SSLSocket)
                    tls.getSocketFactory().createSocket(plain, server.getHostString(), server.getPort(), true);
            try {
                socket.setUseClientMode(true);
                socket.setSoTimeout(millis);
                socket.startHandshake(); // a refused certificate fails here, not as a missing answer
                return socket;
            } catch (IOException | RuntimeException e) {
                socket.close(); // closes the plain socket under it too
                throw e;
            }
        } catch (IOException | RuntimeException e) {
            plain.close();
            throw e;
        }
    }
}

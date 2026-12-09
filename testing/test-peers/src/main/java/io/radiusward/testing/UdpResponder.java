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
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * A minimal RADIUS accounting server over UDP on 127.0.0.1: keeps every authentic Accounting-Request (its
 * Message-Authenticator checked when it has one) and answers it, unless told to stay {@link #silent}, as a home server
 * that is down.
 */
public final class UdpResponder implements AutoCloseable {

    private final DatagramSocket socket;
    private final byte[] secret;
    /** The authentic Accounting-Requests, as they arrived. */
    public final List<byte[]> packets = new CopyOnWriteArrayList<>();
    /** Keep requests but answer none. */
    public final AtomicBoolean silent = new AtomicBoolean();

    public UdpResponder(byte[] secret) throws IOException {
        this.secret = secret;
        socket = new DatagramSocket(0, InetAddress.getLoopbackAddress());
        Thread thread = new Thread(this::serve, "udp-responder");
        thread.setDaemon(true);
        thread.start();
    }

    public String address() {
        return "127.0.0.1:" + socket.getLocalPort();
    }

    private void serve() {
        byte[] buffer = new byte[4096];
        byte[] answer = new byte[4096];
        RadiusPacket packet = new RadiusPacket();
        RadiusAuthenticator authenticator = new RadiusAuthenticator();
        AccountingResponses responses = new AccountingResponses(new RadiusAuthenticator());
        DatagramPacket in = new DatagramPacket(buffer, buffer.length);
        while (!socket.isClosed()) {
            try {
                in.setLength(buffer.length);
                socket.receive(in);
                byte[] request = Arrays.copyOf(buffer, in.getLength());
                if (packet.wrap(new UnsafeBuffer(request), 0, request.length) != DecodeStatus.OK
                        || !authenticator.verifyAccountingRequest(packet, secret)
                        || !authenticator.verifyRequestMessageAuthenticator(packet, secret)) {
                    continue;
                }
                packets.add(request);
                if (silent.get()) {
                    continue;
                }
                int n = responses.encode(packet, new UnsafeBuffer(answer), 0, secret, packet.hasMessageAuthenticator());
                socket.send(new DatagramPacket(answer, n, in.getSocketAddress()));
            } catch (IOException e) {
                return; // closed
            }
        }
    }

    @Override
    public void close() {
        socket.close();
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.eap;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.testing.TestPki;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * The peer against a bare JDK TLS server that frames as RFC 5216 says: the peer fragments its flights and waits for
 * acknowledgements, and both sides derive the same MSK through {@link EapTlsFormat}.
 */
class EapTlsPeerTest {

    @TempDir
    Path dir;

    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void aHandshakeInSmallFragmentsEndsWithTheSameMskOnBothSides(String protocol) throws Exception {
        TestPki pki = new TestPki(dir, "eap");
        SSLEngine server = TestPki.clientContext(pki.server, pki.ca).createSSLEngine();
        server.setUseClientMode(false);
        server.setNeedClientAuth(true);
        server.setEnabledProtocols(new String[] {protocol});
        EapTlsPeer peer = new EapTlsPeer(
                TestPki.clientContext(pki.client("alice"), pki.ca), "radius.test", 0, protocol, 100, null, 0);

        byte[] answer = peer.answer(new byte[] {(byte) EapTlsFormat.FLAG_START});
        ByteArrayOutputStream fromPeer = new ByteArrayOutputStream();
        int fragments = 0;
        for (int round = 0; round < 200 && !(peer.established() && done(server)); round++) {
            fragments++;
            int flags = answer[0] & 0xFF;
            int offset = (flags & EapTlsFormat.FLAG_LENGTH) != 0 ? 5 : 1;
            fromPeer.write(answer, offset, answer.length - offset);
            if ((flags & EapTlsFormat.FLAG_MORE) != 0) {
                answer = peer.answer(new byte[] {0}); // the server acknowledges the fragment
                continue;
            }
            byte[] flight = drive(server, fromPeer.toByteArray());
            fromPeer.reset();
            byte[] request = new byte[1 + flight.length]; // the server's flight in one request
            System.arraycopy(flight, 0, request, 1, flight.length);
            answer = peer.answer(request);
        }

        assertThat(peer.established()).isTrue();
        assertThat(done(server)).isTrue();
        assertThat(fragments)
                .as("100-byte fragments: a certificate takes several")
                .isGreaterThan(4);
        byte[] serverMsk = EapTlsFormat.msk((ExtendedSSLSession) server.getSession(), EapPacket.TYPE_TLS);
        assertThat(peer.msk(EapPacket.TYPE_TLS)).hasSize(64).isEqualTo(serverMsk);
        assertThat(peer.msk(EapPacket.TYPE_TTLS))
                .as("another label (TLS 1.2) or another context (TLS 1.3): other keys")
                .isNotEqualTo(serverMsk);
    }

    /**
     * A server that closes the tunnel and sends more in the same message: the closed engine reads none of it, so the
     * peer reports the failure instead of offering it the rest forever.
     */
    @ParameterizedTest
    @ValueSource(strings = {"TLSv1.2", "TLSv1.3"})
    void aServerThatClosesTheTunnelAndSendsMoreIsAFailureNotALoop(String protocol) throws Exception {
        TestPki pki = new TestPki(dir, "eap");
        SSLEngine server = TestPki.clientContext(pki.server, pki.ca).createSSLEngine();
        server.setUseClientMode(false);
        server.setEnabledProtocols(new String[] {protocol});
        EapTlsPeer peer =
                new EapTlsPeer(TestPki.clientContext(null, pki.ca), "radius.test", 0, protocol, 16_000, null, 0);
        byte[] answer = peer.answer(new byte[] {(byte) EapTlsFormat.FLAG_START});
        for (int round = 0; round < 50 && !(peer.established() && done(server)); round++) {
            int offset = (answer[0] & EapTlsFormat.FLAG_LENGTH) != 0 ? 5 : 1;
            byte[] flight = drive(server, java.util.Arrays.copyOfRange(answer, offset, answer.length));
            byte[] request = new byte[1 + flight.length];
            System.arraycopy(flight, 0, request, 1, flight.length);
            answer = peer.answer(request);
        }
        assertThat(peer.established()).isTrue();

        server.closeOutbound();
        ByteBuffer net = ByteBuffer.allocate(64 * 1024);
        server.wrap(ByteBuffer.allocate(0), net);
        byte[] closing = new byte[1 + net.position() + 7]; // no flags, the close_notify, then seven more bytes
        System.arraycopy(net.array(), 0, closing, 1, net.position());
        java.util.Arrays.fill(closing, 1 + net.position(), closing.length, (byte) 0x17);
        org.junit.jupiter.api.Assertions.assertTimeoutPreemptively(
                java.time.Duration.ofSeconds(20),
                () -> org.assertj.core.api.Assertions.assertThatThrownBy(() -> peer.answer(closing))
                        .isInstanceOf(javax.net.ssl.SSLException.class)
                        .hasMessageContaining("closed the TLS tunnel"));
    }

    private static boolean done(SSLEngine engine) {
        return engine.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING;
    }

    /** Feeds the peer's records to the server's engine and returns what it writes back. */
    private static byte[] drive(SSLEngine engine, byte[] records) throws Exception {
        ByteBuffer in = ByteBuffer.wrap(records);
        ByteBuffer app = ByteBuffer.allocate(64 * 1024);
        ByteBuffer net = ByteBuffer.allocate(64 * 1024);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        if (done(engine) && !in.hasRemaining()) {
            return new byte[0];
        }
        engine.beginHandshake();
        while (true) {
            switch (engine.getHandshakeStatus()) {
                case NEED_TASK -> {
                    Runnable task;
                    while ((task = engine.getDelegatedTask()) != null) {
                        task.run();
                    }
                }
                case NEED_WRAP -> {
                    net.clear();
                    engine.wrap(ByteBuffer.allocate(0), net);
                    net.flip();
                    out.write(net.array(), 0, net.limit());
                }
                case NEED_UNWRAP, NEED_UNWRAP_AGAIN -> {
                    if (!in.hasRemaining()) {
                        return out.toByteArray();
                    }
                    app.clear();
                    engine.unwrap(in, app);
                }
                default -> {
                    while (in.hasRemaining()) {
                        app.clear();
                        engine.unwrap(in, app);
                    }
                    return out.toByteArray();
                }
            }
        }
    }
}

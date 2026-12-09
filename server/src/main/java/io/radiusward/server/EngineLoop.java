/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.io.IOException;
import java.nio.ByteBuffer;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLException;

/**
 * The {@link SSLEngine} loops of the RADIUS server's TLS and DTLS peers, written once: RadSec and plain TCP connections
 * ({@link StreamConnection}), home servers over TLS ({@link TlsClient}), DTLS associations ({@link DtlsServer}) and home
 * servers over DTLS ({@link HomeDtlsClient}). Each engine status is handled here; a transport says only what differs:
 * where the handshake tasks run, where encrypted bytes go, and what becomes of the plaintext. Allocates nothing.
 */
final class EngineLoop {

    /** Nothing to encrypt: wrapping it makes the engine's next handshake message. Never written to. */
    static final ByteBuffer EMPTY = ByteBuffer.allocate(0);

    private EngineLoop() {}

    /** What a transport does around its engine. */
    interface Peer {
        SSLEngine engine();

        /** Whether to drive on; {@code false} once the transport closed. */
        boolean open();

        /**
         * The engine needs its delegated tasks run (certificate checks, OCSP): runs them here and returns {@code true}
         * to drive on, as the home server clients do; the server's peers hand them to the handshake threads instead,
         * keeping what is left of {@code in}, and return {@code false} to stop until they are done.
         */
        default boolean handshakeTasks(ByteBuffer in) throws IOException {
            SslEngines.runTasks(engine());
            return true;
        }

        /** Encrypts {@code plain}, or the next handshake message for {@link #EMPTY}, and sends or keeps the result. */
        void wrap(ByteBuffer plain) throws IOException;

        /** The handshake is done: each engine result that says so, so possibly more than once for one handshake. */
        void finished() throws IOException;
    }

    /** TLS over TCP: records arrive in pieces, the plaintext is a stream of RADIUS packets. */
    interface Stream extends Peer {
        /** Hands the whole packets in the plaintext on; {@code false} when their receiver is full: driving stops. */
        boolean deliver() throws IOException;

        /** The output buffer with room for {@code need} more bytes: grown, or an exception past its limit. */
        ByteBuffer output(int need) throws IOException;
    }

    /** DTLS: one record per datagram at most, one RADIUS packet per record; a datagram may be lost. */
    interface Datagram extends Peer {
        /** One decrypted record of {@code length} bytes at the start of the plaintext. */
        void record(int length) throws IOException;

        /** Sends one datagram the engine made; a full socket buffer may drop it, retransmission covers that. */
        void transmit(ByteBuffer datagram) throws IOException;
    }

    /**
     * Drives a stream's engine over what was read: handshake steps, then each packet of the plaintext to
     * {@link Stream#deliver}. {@code in} is flipped for reading; what is left of it stays for the next read.
     *
     * @return {@code false} if the peer closed TLS
     */
    static boolean unwrap(Stream peer, ByteBuffer in, ByteBuffer plain) throws IOException {
        SSLEngine engine = peer.engine();
        while (peer.open()) {
            int step = handshake(peer, engine, in);
            if (step == STOP) {
                return true;
            }
            if (step == AGAIN) {
                continue;
            }
            SSLEngineResult r = engine.unwrap(in, plain);
            switch (r.getStatus()) {
                case BUFFER_UNDERFLOW -> {
                    return true; // the rest of the record is still on its way
                }
                case BUFFER_OVERFLOW -> {
                    if (!peer.deliver()) {
                        return true; // the rest stays encrypted in the input until the receiver has room
                    }
                    if (plain.remaining() < engine.getSession().getApplicationBufferSize()) {
                        throw new SSLException("plaintext buffer full");
                    }
                }
                case CLOSED -> {
                    return false;
                }
                default -> {}
            }
            if (r.getHandshakeStatus() == HandshakeStatus.FINISHED) {
                peer.finished();
            }
            if (!peer.deliver()) {
                return true;
            }
        }
        return true;
    }

    private static final int UNWRAP = 0;
    private static final int AGAIN = 1;
    private static final int STOP = 2;

    /**
     * The handshake's part of a loop turn: tasks run or handed off, a handshake message wrapped, or nothing left to
     * read. {@link #UNWRAP} when the input is to be unwrapped next.
     */
    private static int handshake(Peer peer, SSLEngine engine, ByteBuffer in) throws IOException {
        HandshakeStatus hs = engine.getHandshakeStatus();
        if (hs == HandshakeStatus.NEED_TASK) {
            return peer.handshakeTasks(in) ? AGAIN : STOP;
        }
        if (hs == HandshakeStatus.NEED_WRAP) {
            peer.wrap(EMPTY);
            return AGAIN;
        }
        return !in.hasRemaining() && hs != HandshakeStatus.NEED_UNWRAP_AGAIN ? STOP : UNWRAP;
    }

    /** Encrypts all of {@code plain} into a stream's output, or one handshake message for {@link #EMPTY}. */
    static void wrap(Stream peer, ByteBuffer plain) throws IOException {
        SSLEngine engine = peer.engine();
        do {
            // asked each time: finished() may have written to the output, and grown it, meanwhile
            SSLEngineResult r =
                    engine.wrap(plain, peer.output(engine.getSession().getPacketBufferSize()));
            if (r.getStatus() == SSLEngineResult.Status.CLOSED) {
                throw new SSLException("TLS closed");
            }
            if (r.getHandshakeStatus() == HandshakeStatus.FINISHED) {
                peer.finished();
            }
        } while (plain.hasRemaining());
    }

    /**
     * Drives a DTLS engine over one datagram: handshake steps, then each decrypted record to {@link Datagram#record}.
     * A record that does not decrypt or fit is dropped, as a datagram may be.
     *
     * @return {@code false} if the peer closed DTLS
     */
    static boolean unwrap(Datagram peer, ByteBuffer in, ByteBuffer plain) throws IOException {
        SSLEngine engine = peer.engine();
        while (peer.open()) {
            int step = handshake(peer, engine, in);
            if (step == STOP) {
                return true;
            }
            if (step == AGAIN) {
                continue;
            }
            plain.clear();
            SSLEngineResult r = engine.unwrap(in, plain);
            if (r.getStatus() == SSLEngineResult.Status.CLOSED) {
                return false;
            }
            if (r.getStatus() != SSLEngineResult.Status.OK) {
                return true; // a record that does not fit: dropped, as a datagram may be
            }
            if (r.getHandshakeStatus() == HandshakeStatus.FINISHED) {
                peer.finished();
            }
            if (r.bytesProduced() > 0) {
                peer.record(r.bytesProduced());
            } else if (r.bytesConsumed() == 0 && r.getHandshakeStatus() == HandshakeStatus.NEED_UNWRAP) {
                return true; // nothing more to make of this datagram
            }
        }
        return true;
    }

    /**
     * Encrypts {@code plain} (one RADIUS packet per record), or the next handshake message for {@link #EMPTY}, and
     * transmits each datagram the engine makes, through {@code out}.
     */
    static void wrap(Datagram peer, ByteBuffer plain, ByteBuffer out) throws IOException {
        SSLEngine engine = peer.engine();
        do {
            out.clear();
            SSLEngineResult r = engine.wrap(plain, out);
            out.flip();
            if (out.hasRemaining()) {
                peer.transmit(out);
            }
            if (r.getStatus() == SSLEngineResult.Status.CLOSED) {
                throw new SSLException("DTLS closed"); // after sending the close_notify the engine made
            }
            if (r.getStatus() != SSLEngineResult.Status.OK) {
                throw new SSLException("DTLS record does not fit: " + r.getStatus());
            }
            if (r.getHandshakeStatus() == HandshakeStatus.FINISHED) {
                peer.finished();
            }
        } while (plain.hasRemaining());
    }

    /**
     * The last handshake flight again (RFC 6347 §4.2.4): the JDK sends it again when wrapping while it waits for the
     * peer; stops where the engine needs its tasks and they went to the handshake threads.
     */
    static void retransmit(Datagram peer) throws IOException {
        SSLEngine engine = peer.engine();
        do {
            peer.wrap(EMPTY);
            if (engine.getHandshakeStatus() == HandshakeStatus.NEED_TASK && !peer.handshakeTasks(EMPTY)) {
                return;
            }
        } while (engine.getHandshakeStatus() == HandshakeStatus.NEED_WRAP);
    }
}

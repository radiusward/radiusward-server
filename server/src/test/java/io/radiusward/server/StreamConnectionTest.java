/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.Await;
import io.radiusward.testing.TestPki;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLSocket;
import org.agrona.concurrent.UnsafeBuffer;
import org.agrona.concurrent.ringbuffer.RingBuffer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * One RadSec or RADIUS-over-TCP connection on its own, over a loopback socket pair with the agents' rings and no agent:
 * packets framed from the stream, the other port's kind refused, a full ring pausing the connection until there is
 * room, malformed packets closing it, replies written back, and a TLS handshake through the handshake threads.
 */
class StreamConnectionTest {

    private static final byte[] SECRET = "tcp".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path dir;

    private final NasClient router = NasClient.builder("router", 1)
            .network(0x7F000001, 32)
            .secret(SECRET)
            .build();
    private final RadsecLink link = new RadsecLink(new NasClient[] {router});
    private final RadsecPeers peers = new RadsecPeers(NasRegistry.of(List.of(router)), link, true);
    private final EnumCounters<RadsecAgent.Counter> counters = new EnumCounters<>(RadsecAgent.Counter.class);
    private final HandshakeTasks tasks = new HandshakeTasks(1, 4);
    private final List<StreamConnection> established = new ArrayList<>();

    private ServerSocketChannel listener;
    private Selector selector;
    private SocketChannel accepted;

    @BeforeEach
    void listen() throws IOException {
        listener = ServerSocketChannel.open().bind(new InetSocketAddress("127.0.0.1", 0));
        selector = Selector.open();
    }

    @AfterEach
    void close() throws IOException {
        tasks.close();
        selector.close();
        listener.close();
        if (accepted != null) {
            accepted.close();
        }
    }

    /** The server side of a new connection from {@code client}, bound to the NAS at once as plain TCP is. */
    private StreamConnection plain(java.net.Socket client, PortKind port) throws IOException {
        client.connect(listener.getLocalAddress());
        StreamConnection c = connection(null, port);
        c.nas = 0;
        return c;
    }

    private StreamConnection connection(SSLEngine engine, PortKind port) throws IOException {
        accepted = listener.accept();
        accepted.configureBlocking(false);
        StreamConnection c =
                new StreamConnection(3, 5, accepted, engine, 0, port, counters, peers, this::established, tasks);
        c.key = accepted.register(selector, SelectionKey.OP_READ, c);
        return c;
    }

    /** What the agent does when a handshake is done: binds the connection to its NAS entry. */
    private void established(StreamConnection c) {
        established.add(c);
        c.nas = 0;
    }

    private static byte[] packet(int code, int identifier) {
        byte[] p = new byte[20];
        p[0] = (byte) code;
        p[1] = (byte) identifier;
        p[3] = 20;
        return p;
    }

    /** Reads until {@code ring} holds {@code count} packets, each with the connection's route; their identifiers. */
    private static List<Integer> awaitPackets(StreamConnection c, RingBuffer ring, int count) {
        List<Integer> identifiers = new ArrayList<>();
        Await.until(Duration.ofSeconds(5), count + " packets", () -> {
            try {
                assertThat(c.read(0)).isTrue();
            } catch (IOException e) {
                throw new AssertionError(e);
            }
            ring.read((type, buffer, index, length) -> {
                assertThat(buffer.getLong(index)).isEqualTo(c.route());
                identifiers.add(buffer.getByte(index + 12 + 1) & 0xFF);
            });
            return identifiers.size() >= count;
        });
        return identifiers;
    }

    @Test
    void packetsAreFramedFromTheStreamHoweverTheyArrive() throws Exception {
        try (java.net.Socket client = new java.net.Socket()) {
            StreamConnection c = plain(client, PortKind.TCP_ACCOUNTING);
            OutputStream out = client.getOutputStream();
            byte[] two = new byte[40];
            System.arraycopy(packet(RadiusCode.ACCOUNTING_REQUEST, 1), 0, two, 0, 20);
            System.arraycopy(packet(RadiusCode.ACCOUNTING_REQUEST, 2), 0, two, 20, 20);
            out.write(two); // two in one segment
            out.write(packet(RadiusCode.ACCOUNTING_REQUEST, 3), 0, 7); // and one in two
            out.flush();
            assertThat(awaitPackets(c, link.toAccounting, 2)).containsExactly(1, 2);
            out.write(packet(RadiusCode.ACCOUNTING_REQUEST, 3), 7, 13);
            assertThat(awaitPackets(c, link.toAccounting, 1)).containsExactly(3);
            assertThat(counters.get(RadsecAgent.Counter.REQUESTS)).isEqualTo(3);
        }
    }

    @Test
    void eachPlainPortRefusesTheOtherPortsKind() throws Exception {
        try (java.net.Socket client = new java.net.Socket()) {
            StreamConnection c = plain(client, PortKind.TCP_AUTH);
            client.getOutputStream().write(packet(RadiusCode.ACCOUNTING_REQUEST, 1));
            client.getOutputStream().write(packet(RadiusCode.ACCESS_REQUEST, 2));
            assertThat(awaitPackets(c, link.toAuth, 1)).containsExactly(2);
            assertThat(counters.get(RadsecAgent.Counter.NOT_HANDLED)).isEqualTo(1);
            assertThat(link.toAccounting.size()).isZero();
        }
    }

    @Test
    void aFullRingPausesTheConnectionUntilThereIsRoom() throws Exception {
        UnsafeBuffer filler = new UnsafeBuffer(new byte[4096]);
        int filled = 0;
        while (RadsecLink.request(link.toAccounting, 1, 0, filler, 0, 4096)) {
            filled++;
        }
        while (RadsecLink.request(link.toAccounting, 1, 0, filler, 0, 1)) {
            filled++; // to the last byte
        }
        try (java.net.Socket client = new java.net.Socket()) {
            StreamConnection c = plain(client, PortKind.TCP_ACCOUNTING);
            client.getOutputStream().write(packet(RadiusCode.ACCOUNTING_REQUEST, 9));
            Await.until(Duration.ofSeconds(5), "paused", () -> {
                try {
                    c.read(0);
                } catch (IOException e) {
                    throw new AssertionError(e);
                }
                return c.paused;
            });
            assertThat(counters.get(RadsecAgent.Counter.PAUSED)).isEqualTo(1);
            assertThat(c.key.interestOps())
                    .as("the socket is not read meanwhile")
                    .isZero();
            assertThat(c.read(0)).isTrue();
            for (int turn = 0; turn < 5; turn++) { // offered again each time the agent works, the ring still full
                assertThat(c.resumeDispatch(0)).isTrue();
                assertThat(c.paused).isTrue();
            }
            assertThat(counters.get(RadsecAgent.Counter.PAUSED))
                    .as("one pause, however long it lasts")
                    .isEqualTo(1);

            assertThat(link.toAccounting.read((type, buffer, index, length) -> {}, filled))
                    .isEqualTo(filled);
            assertThat(c.resumeDispatch(0)).isTrue();
            assertThat(c.paused).isFalse();
            assertThat(c.key.interestOps()).isEqualTo(SelectionKey.OP_READ);
            List<Integer> identifiers = new ArrayList<>();
            for (int i = 0; i < 2; i++) { // a read stops at the ring's end, where the packet wrapped to its start
                link.toAccounting.read(
                        (type, buffer, index, length) -> identifiers.add(buffer.getByte(index + 13) & 0xFF));
            }
            assertThat(identifiers).as("nothing dropped").containsExactly(9);
        }
    }

    /**
     * While a connection's handshake tasks run on a handshake thread, that thread holds the engine's lock (for an
     * OCSP answer, seconds). Closing the connection must not touch the engine then, or the agent waits with it.
     */
    @Test
    void closingWhileHandshakeTasksRunLeavesTheEngineAlone() throws Exception {
        TestPki pki = new TestPki(dir, "shut");
        SSLContext serverContext = TestPki.clientContext(pki.server, pki.ca);
        try (java.net.Socket client = new java.net.Socket()) {
            client.connect(listener.getLocalAddress());
            SSLEngine engine = serverContext.createSSLEngine();
            engine.setUseClientMode(false);
            StreamConnection busy = connection(engine, PortKind.RADSEC);
            busy.tasksPending = true;
            busy.shut();
            assertThat(engine.isOutboundDone())
                    .as("not closed here: its lock is a handshake thread's")
                    .isFalse();
            assertThat(busy.channel.isOpen()).isFalse();
            assertThat(busy.key.isValid()).isFalse();
        }
        try (java.net.Socket client = new java.net.Socket()) {
            client.connect(listener.getLocalAddress());
            SSLEngine engine = serverContext.createSSLEngine();
            engine.setUseClientMode(false);
            StreamConnection idle = connection(engine, PortKind.RADSEC);
            idle.shut();
            assertThat(engine.isOutboundDone())
                    .as("no tasks running: closed with a close_notify")
                    .isTrue();
            assertThat(idle.channel.isOpen()).isFalse();
        }
    }

    @Test
    void aMalformedLengthClosesTheConnection() throws Exception {
        try (java.net.Socket client = new java.net.Socket()) {
            StreamConnection c = plain(client, PortKind.TCP_ACCOUNTING);
            byte[] bad = packet(RadiusCode.ACCOUNTING_REQUEST, 1);
            bad[3] = 19; // shorter than a header (RFC 6613 §2.6.4)
            client.getOutputStream().write(bad);
            assertThatThrownBy(() -> Await.until(Duration.ofSeconds(5), "read", () -> {
                        try {
                            c.read(0);
                        } catch (IOException e) {
                            throw new java.io.UncheckedIOException(e);
                        }
                        return false;
                    }))
                    .hasRootCauseMessage("malformed RADIUS packet over TCP");
            assertThat(counters.get(RadsecAgent.Counter.MALFORMED)).isEqualTo(1);
        }
    }

    @Test
    void repliesAreWrittenBackAndAClosedPeerIsSeen() throws Exception {
        try (java.net.Socket client = new java.net.Socket()) {
            StreamConnection c = plain(client, PortKind.TCP_ACCOUNTING);
            c.send(ByteBuffer.wrap(packet(RadiusCode.ACCOUNTING_RESPONSE, 4)));
            c.flush();
            byte[] reply = client.getInputStream().readNBytes(20);
            assertThat(reply[0] & 0xFF).isEqualTo(RadiusCode.ACCOUNTING_RESPONSE);
            assertThat(reply[1]).isEqualTo((byte) 4);

            client.shutdownOutput();
            Await.until(Duration.ofSeconds(5), "end of stream", () -> {
                try {
                    return !c.read(0);
                } catch (IOException e) {
                    throw new AssertionError(e);
                }
            });
            c.shut();
            assertThat(accepted.isOpen()).isFalse();
        }
    }

    @Test
    void aTlsConnectionCarriesPacketsOnceItsHandshakeIsDone() throws Exception {
        TestPki pki = new TestPki(dir, "stream");
        SSLContext serverContext = TestPki.clientContext(pki.server, pki.ca);
        SSLContext clientContext = TestPki.clientContext(pki.client("router"), pki.ca);
        try (SSLSocket client = (SSLSocket) clientContext.getSocketFactory().createSocket()) {
            client.connect(listener.getLocalAddress());
            SSLEngine engine = serverContext.createSSLEngine();
            engine.setUseClientMode(false);
            engine.setNeedClientAuth(true);
            engine.beginHandshake();
            StreamConnection c = connection(engine, PortKind.RADSEC);
            Thread handshake = Thread.ofPlatform().start(() -> {
                try {
                    client.startHandshake();
                    client.getOutputStream().write(packet(RadiusCode.ACCESS_REQUEST, 6));
                    client.getOutputStream().flush();
                } catch (IOException e) {
                    throw new java.io.UncheckedIOException(e);
                }
            });
            List<Integer> identifiers = new ArrayList<>();
            Await.until(Duration.ofSeconds(10), "the packet over TLS", () -> {
                try {
                    Object done;
                    while ((done = tasks.poll()) != null) {
                        assertThat(done).isSameAs(c);
                        assertThat(c.resume(0)).isTrue(); // the certificate checks ran on the handshake thread
                    }
                    assertThat(c.read(0)).isTrue();
                } catch (IOException e) {
                    throw new AssertionError(e);
                }
                link.toAuth.read((type, buffer, index, length) -> identifiers.add(buffer.getByte(index + 13) & 0xFF));
                return !identifiers.isEmpty();
            });
            handshake.join();
            assertThat(established).containsExactly(c);
            assertThat(identifiers).containsExactly(6);

            c.send(ByteBuffer.wrap(packet(RadiusCode.ACCESS_ACCEPT, 6)));
            c.flush();
            InputStream in = client.getInputStream();
            byte[] reply = in.readNBytes(20);
            assertThat(reply[0] & 0xFF).isEqualTo(RadiusCode.ACCESS_ACCEPT);
            c.shut();
        }
    }
}

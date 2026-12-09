/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.testing.TestPki;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The engine loops on their own: both ends of a TLS stream and of a DTLS association driven by {@link EngineLoop} over
 * buffers in memory, no socket. A stream's packets framed however the bytes arrive, a full receiver stopping the loop
 * with nothing lost, a closed peer, handshake tasks handed off and resumed; DTLS records one packet each, a lost
 * handshake datagram sent again, a corrupted record dropped.
 */
class EngineLoopTest {

    @TempDir
    static Path dir;

    private static TestPki pki;

    @BeforeAll
    static void pki() throws Exception {
        pki = new TestPki(dir, "engine-loop");
    }

    private static SSLEngine engine(String protocol, boolean server) throws Exception {
        TestPki.Issued own = server ? pki.server : pki.client("nas");
        SSLContext context = TestPki.clientContext(own, pki.ca, protocol);
        SSLEngine engine = server ? context.createSSLEngine() : context.createSSLEngine("localhost", 2083);
        engine.setUseClientMode(!server);
        if (server) {
            engine.setNeedClientAuth(true);
        }
        engine.beginHandshake();
        return engine;
    }

    private static byte[] packet(int identifier, int length) {
        byte[] p = new byte[length];
        p[0] = 4;
        p[1] = (byte) identifier;
        p[2] = (byte) (length >> 8);
        p[3] = (byte) length;
        return p;
    }

    // ---- TLS over a stream
    // -------------------------------------------------------------------------------------------

    /** One end of a TLS stream: what it writes waits in {@link #out}, what it reads arrives in {@link #in}. */
    private static final class StreamEnd implements EngineLoop.Stream {
        final SSLEngine engine;
        ByteBuffer out;
        final ByteBuffer in;
        final ByteBuffer plain;
        final List<Integer> packets = new ArrayList<>();
        int finished;
        boolean full;
        boolean deferTasks;
        int handedOff;

        StreamEnd(SSLEngine engine) {
            this.engine = engine;
            this.out = ByteBuffer.allocate(engine.getSession().getPacketBufferSize());
            this.in = ByteBuffer.allocate(4 * engine.getSession().getPacketBufferSize());
            this.plain = ByteBuffer.allocate(engine.getSession().getApplicationBufferSize() + 4096);
        }

        @Override
        public SSLEngine engine() {
            return engine;
        }

        @Override
        public boolean open() {
            return true;
        }

        @Override
        public boolean handshakeTasks(ByteBuffer rest) {
            if (deferTasks) {
                handedOff++;
                return false;
            }
            SslEngines.runTasks(engine);
            return true;
        }

        @Override
        public void wrap(ByteBuffer plain) throws IOException {
            EngineLoop.wrap(this, plain);
        }

        @Override
        public void finished() {
            finished++;
        }

        @Override
        public boolean deliver() {
            if (full) {
                return false;
            }
            plain.flip();
            while (plain.remaining() >= 4) {
                int length = plain.getShort(plain.position() + 2) & 0xFFFF;
                if (plain.remaining() < length) {
                    break;
                }
                packets.add(plain.get(plain.position() + 1) & 0xFF);
                plain.position(plain.position() + length);
            }
            plain.compact();
            return true;
        }

        @Override
        public ByteBuffer output(int need) throws IOException {
            out = SslEngines.room(out, need, 1 << 20, "not reading");
            return out;
        }

        /** Drives the engine over what has arrived; {@code false} once the other end closed TLS. */
        boolean read() throws IOException {
            in.flip();
            try {
                return EngineLoop.unwrap(this, in, plain);
            } finally {
                in.compact();
            }
        }
    }

    /** Moves up to {@code chunk} bytes of what {@code from} wrote to {@code to}; how many moved. */
    private static int move(StreamEnd from, StreamEnd to, int chunk) {
        from.out.flip();
        int n = Math.min(Math.min(chunk, from.out.remaining()), to.in.remaining());
        to.in.put(from.out.slice(from.out.position(), n));
        from.out.position(from.out.position() + n);
        from.out.compact();
        return n;
    }

    /** Both ends driven until the handshake is done and nothing more moves, {@code chunk} bytes at a time. */
    private static void exchange(StreamEnd a, StreamEnd b, int chunk) throws IOException {
        a.read(); // the client's first flight
        for (int i = 0; i < 100_000; i++) {
            int moved = move(a, b, chunk);
            b.read();
            moved += move(b, a, chunk);
            a.read();
            if (moved == 0 && a.finished > 0 && b.finished > 0) {
                return;
            }
        }
        throw new AssertionError("no handshake");
    }

    private static StreamEnd[] tls() throws Exception {
        StreamEnd client = new StreamEnd(engine("TLS", false));
        StreamEnd server = new StreamEnd(engine("TLS", true));
        exchange(client, server, Integer.MAX_VALUE);
        return new StreamEnd[] {client, server};
    }

    @Test
    void aStreamHandshakesOnceAndFramesPacketsHoweverTheBytesArrive() throws Exception {
        StreamEnd client = new StreamEnd(engine("TLS", false));
        StreamEnd server = new StreamEnd(engine("TLS", true));
        exchange(client, server, 7); // every record in pieces
        assertThat(client.finished).isPositive();
        assertThat(server.finished).isPositive();

        byte[] two = new byte[60];
        System.arraycopy(packet(1, 20), 0, two, 0, 20);
        System.arraycopy(packet(2, 40), 0, two, 20, 40);
        client.wrap(ByteBuffer.wrap(two));
        client.wrap(ByteBuffer.wrap(packet(3, 4096)));
        exchange(client, server, 5);
        assertThat(server.packets).containsExactly(1, 2, 3);

        server.wrap(ByteBuffer.wrap(packet(9, 20)));
        exchange(client, server, Integer.MAX_VALUE);
        assertThat(client.packets).containsExactly(9);
    }

    @Test
    void aFullReceiverStopsTheLoopAndLosesNothing() throws Exception {
        StreamEnd[] ends = tls();
        StreamEnd client = ends[0];
        StreamEnd server = ends[1];
        server.full = true;
        client.wrap(ByteBuffer.wrap(packet(1, 20)));
        client.wrap(ByteBuffer.wrap(packet(2, 20)));
        move(client, server, Integer.MAX_VALUE);
        assertThat(server.read()).isTrue();
        assertThat(server.packets).isEmpty();

        server.full = false;
        assertThat(server.read()).isTrue();
        assertThat(server.packets).containsExactly(1, 2);
    }

    @Test
    void aPeerThatClosesTlsIsSeen() throws Exception {
        StreamEnd[] ends = tls();
        ends[0].engine.closeOutbound();
        ends[0].engine.wrap(EngineLoop.EMPTY, ends[0].output(1 << 14)); // close_notify, as the peers send it
        move(ends[0], ends[1], Integer.MAX_VALUE);
        assertThat(ends[1].read()).isFalse();
        assertThatThrownBy(() -> ends[0].wrap(ByteBuffer.wrap(packet(1, 20)))).hasMessage("TLS closed");
    }

    @Test
    void handshakeTasksHandedOffStopTheLoopUntilResumed() throws Exception {
        StreamEnd client = new StreamEnd(engine("TLS", false));
        StreamEnd server = new StreamEnd(engine("TLS", true));
        server.deferTasks = true;
        client.read();
        for (int i = 0; i < 1000 && (client.finished == 0 || server.finished == 0); i++) {
            move(client, server, Integer.MAX_VALUE);
            server.read();
            if (server.engine.getHandshakeStatus() == javax.net.ssl.SSLEngineResult.HandshakeStatus.NEED_TASK) {
                SslEngines.runTasks(server.engine); // what the handshake threads do; then the agent resumes
                server.read();
            }
            move(server, client, Integer.MAX_VALUE);
            client.read();
        }
        assertThat(server.handedOff).as("tasks handed off, not run on the loop").isPositive();
        assertThat(server.finished).isPositive();
        assertThat(client.finished).isPositive();
    }

    @Test
    void theOutputGrowsUpToItsLimit() throws IOException {
        ByteBuffer out = ByteBuffer.allocate(8).put(new byte[6]);
        assertThat(SslEngines.room(out, 2, 64, "not reading")).isSameAs(out);
        ByteBuffer grown = SslEngines.room(out, 10, 64, "not reading");
        assertThat(grown.capacity()).isEqualTo(18);
        assertThat(grown.position()).as("what was written is kept").isEqualTo(6);
        assertThatThrownBy(() -> SslEngines.room(grown, 60, 64, "not reading"))
                .isInstanceOf(IOException.class)
                .hasMessage("not reading");
    }

    // ---- DTLS
    // --------------------------------------------------------------------------------------------------------

    /** One end of a DTLS association: the datagrams it sends wait in {@link #sent}. */
    private static final class DatagramEnd implements EngineLoop.Datagram {
        final SSLEngine engine;
        final ByteBuffer out = ByteBuffer.allocate(1 << 16);
        final ByteBuffer plain;
        final Deque<byte[]> sent = new ArrayDeque<>();
        final List<Integer> packets = new ArrayList<>();
        int finished;

        DatagramEnd(SSLEngine engine) {
            this.engine = engine;
            this.plain = ByteBuffer.allocate(engine.getSession().getApplicationBufferSize());
        }

        @Override
        public SSLEngine engine() {
            return engine;
        }

        @Override
        public boolean open() {
            return true;
        }

        @Override
        public boolean handshakeTasks(ByteBuffer rest) {
            SslEngines.runTasks(engine);
            return true;
        }

        @Override
        public void wrap(ByteBuffer plain) throws IOException {
            EngineLoop.wrap(this, plain, out);
        }

        @Override
        public void finished() {
            finished++;
        }

        @Override
        public void record(int length) {
            packets.add(plain.get(1) & 0xFF);
        }

        @Override
        public void transmit(ByteBuffer datagram) {
            byte[] d = new byte[datagram.remaining()];
            datagram.get(d);
            sent.add(d);
        }

        boolean receive(byte[] datagram) throws IOException {
            return EngineLoop.unwrap(this, ByteBuffer.wrap(datagram), plain);
        }
    }

    /** Delivers what each end sent to the other until the handshake is done and nothing is left. */
    private static void deliverAll(DatagramEnd a, DatagramEnd b) throws IOException {
        for (int i = 0; i < 1000 && !(a.sent.isEmpty() && b.sent.isEmpty()); i++) {
            byte[] d;
            while ((d = a.sent.poll()) != null) {
                b.receive(d);
            }
            while ((d = b.sent.poll()) != null) {
                a.receive(d);
            }
        }
    }

    @Test
    void dtlsCarriesOnePacketPerRecordAndResendsALostFlight() throws Exception {
        DatagramEnd client = new DatagramEnd(engine("DTLS", false));
        DatagramEnd server = new DatagramEnd(engine("DTLS", true));
        client.receive(new byte[0]); // the ClientHello
        assertThat(client.sent).isNotEmpty();
        client.sent.clear(); // lost on the way
        EngineLoop.retransmit(client);
        assertThat(client.sent).as("sent again").isNotEmpty();
        deliverAll(client, server);
        assertThat(client.finished).isPositive();
        assertThat(server.finished).isPositive();

        client.wrap(ByteBuffer.wrap(packet(5, 20)));
        client.wrap(ByteBuffer.wrap(packet(6, 1000)));
        deliverAll(client, server);
        assertThat(server.packets).containsExactly(5, 6);
    }

    @Test
    void aCorruptedRecordIsDroppedAsADatagramMayBe() throws Exception {
        DatagramEnd client = new DatagramEnd(engine("DTLS", false));
        DatagramEnd server = new DatagramEnd(engine("DTLS", true));
        client.receive(new byte[0]);
        deliverAll(client, server);
        assertThat(server.finished).isPositive();

        client.wrap(ByteBuffer.wrap(packet(7, 20)));
        byte[] record = client.sent.poll();
        byte[] corrupted = Arrays.copyOf(record, record.length);
        corrupted[corrupted.length - 1] ^= 1;
        assertThat(server.receive(corrupted)).isTrue();
        assertThat(server.packets).isEmpty();
        assertThat(server.receive(record)).isTrue();
        assertThat(server.packets).containsExactly(7);
    }

    @Test
    void aDtlsPeerThatClosesIsSeen() throws Exception {
        DatagramEnd client = new DatagramEnd(engine("DTLS", false));
        DatagramEnd server = new DatagramEnd(engine("DTLS", true));
        client.receive(new byte[0]);
        deliverAll(client, server);
        client.engine.closeOutbound();
        assertThatThrownBy(() -> client.wrap(EngineLoop.EMPTY)).hasMessage("DTLS closed");
        assertThat(server.receive(client.sent.poll())).as("close_notify").isFalse();
    }
}

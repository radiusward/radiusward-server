/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.tacacs.codec.Obfuscation;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsEncoder;
import io.radiusward.tacacs.codec.TacacsPacket;
import io.radiusward.tacacs.codec.TacacsStatus;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntUnaryOperator;
import java.util.stream.Collectors;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code radclient tacacs load}: tasks in order, records sent again unchanged, every attempt in the ack log. */
class TacacsLoadTest {

    private static final String KEY = "tac_plus_key";

    @TempDir
    Path dir;

    private FakeAccounting server;

    @AfterEach
    void stop() throws IOException {
        if (server != null) {
            server.close();
        }
    }

    /**
     * Answers accounting REQUESTs as {@code answer} says for the n-th request (from 1): a status, or -1 to close the
     * connection without an answer. Keeps every request's body, revealed.
     */
    static final class FakeAccounting implements AutoCloseable {

        static final int DROP = -1;

        final List<String> bodies = Collections.synchronizedList(new ArrayList<>());
        private final ServerSocket socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        private final AtomicInteger requests = new AtomicInteger();
        private final IntUnaryOperator answer;

        FakeAccounting(IntUnaryOperator answer) throws IOException {
            this.answer = answer;
            Thread.ofPlatform().daemon().start(this::accept);
        }

        int port() {
            return socket.getLocalPort();
        }

        private void accept() {
            try {
                while (true) {
                    Socket s = socket.accept();
                    Thread.ofPlatform().daemon().start(() -> serve(s));
                }
            } catch (IOException closed) {
                // the test is over
            }
        }

        private void serve(Socket s) {
            Obfuscation pad = new Obfuscation();
            TacacsEncoder encoder = new TacacsEncoder();
            try (s) {
                DataInputStream in = new DataInputStream(s.getInputStream());
                while (true) {
                    byte[] head = new byte[Tacacs.HEADER_LENGTH];
                    in.readFully(head);
                    int length = new UnsafeBuffer(head).getInt(8, ByteOrder.BIG_ENDIAN);
                    byte[] packet = java.util.Arrays.copyOf(head, Tacacs.HEADER_LENGTH + length);
                    in.readFully(packet, Tacacs.HEADER_LENGTH, length);
                    UnsafeBuffer b = new UnsafeBuffer(packet);
                    TacacsPacket p = new TacacsPacket();
                    assertThat(p.wrapRequest(b, 0, packet.length, 65_535)).isEqualTo(TacacsStatus.OK);
                    byte[] key = KEY.getBytes(StandardCharsets.US_ASCII);
                    pad.apply(p, b, key);
                    bodies.add(new String(packet, Tacacs.HEADER_LENGTH, length, StandardCharsets.ISO_8859_1));
                    int status = answer.applyAsInt(requests.incrementAndGet());
                    if (status == DROP) {
                        return;
                    }
                    UnsafeBuffer out = new UnsafeBuffer(new byte[256]);
                    int n = encoder.header(p.minorVersion(), p.sequenceNumber() + 1, p.flags(), p.sessionId())
                            .acctReply(out, 0, status, null, null);
                    TacacsPacket reply = new TacacsPacket();
                    assertThat(reply.wrapReply(out, 0, n, 65_535)).isEqualTo(TacacsStatus.OK);
                    pad.apply(reply, out, key);
                    byte[] bytes = new byte[n];
                    out.getBytes(0, bytes);
                    s.getOutputStream().write(bytes);
                }
            } catch (IOException gone) {
                // the client closed the connection
            }
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }
    }

    private static int run(ByteArrayOutputStream out, String... args) {
        return new RadClient(new PrintStream(out, true, StandardCharsets.UTF_8), System.err).run(args);
    }

    private String[] load(String... rest) {
        String[] head = {"tacacs", "load", "--server", "127.0.0.1:" + server.port(), "--key", KEY, "--timeout", "5s"};
        String[] all = java.util.Arrays.copyOf(head, head.length + rest.length);
        System.arraycopy(rest, 0, all, head.length, rest.length);
        return all;
    }

    @Test
    void everyRecordIsAcknowledgedInTheEndAndSentAgainUnchanged() throws Exception {
        // every 4th request refused, the 6th not answered at all: the connection closed under it
        // both connections share that count, so one record may meet every refusal: 7 until the 20 are acknowledged
        server = new FakeAccounting(
                n -> n == 6 ? FakeAccounting.DROP : n % 4 == 0 ? Tacacs.ACCT_STATUS_ERROR : Tacacs.ACCT_STATUS_SUCCESS);
        Path acks = dir.resolve("acks.csv");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int exit = run(
                out,
                load(
                        "--tasks",
                        "5",
                        "--watchdogs",
                        "2",
                        "--connections",
                        "2",
                        "--task-prefix",
                        "t",
                        "--retries",
                        "7",
                        "--ack-log",
                        acks.toString()));

        assertThat(exit).isEqualTo(RadClient.EXIT_OK);
        List<String> lines = Files.readAllLines(acks);
        assertThat(lines.getFirst()).isEqualTo(TacacsLoad.ACK_LOG_HEADER);
        List<String[]> rows = lines.stream().skip(1).map(l -> l.split(",")).toList();
        assertThat(rows).as("every attempt").hasSize(server.bodies.size());
        Map<String, Long> acked = rows.stream()
                .filter(r -> r[3].equals("1"))
                .collect(Collectors.groupingBy(r -> r[0] + "/" + r[1], Collectors.counting()));
        assertThat(acked)
                .as("5 tasks × (start, 2 watchdogs, stop), each acknowledged once")
                .hasSize(20);
        assertThat(acked.values()).containsOnly(1L);
        assertThat(rows.stream().filter(r -> r[3].equals("0"))).isNotEmpty();
        assertThat(rows.stream().filter(r -> r[0].equals("t-0")).map(r -> r[2]).distinct())
                .containsExactly("start", "watchdog", "stop");
        assertThat(server.bodies.stream().distinct())
                .as("a record sent again is the same record: one body per record")
                .hasSize(20);
        assertThat(out.toString(StandardCharsets.UTF_8))
                .contains("records=20 acknowledged=20 failed=0 attempts=" + server.bodies.size());
    }

    @Test
    void recordsNeverAcknowledgedFailTheRun() throws Exception {
        server = new FakeAccounting(n -> Tacacs.ACCT_STATUS_ERROR);
        Path acks = dir.resolve("acks.csv");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int exit = run(out, load("--tasks", "1", "--watchdogs", "0", "--retries", "1", "--ack-log", acks.toString()));
        assertThat(exit).isEqualTo(RadClient.EXIT_TIMEOUT);
        assertThat(out.toString(StandardCharsets.UTF_8)).contains("records=2 acknowledged=0 failed=2 attempts=4");
        assertThat(Files.readAllLines(acks)).hasSize(5).allMatch(l -> l.startsWith("task_id") || l.contains(",0,"));
    }

    @Test
    void theRateSpacesTheRecords() throws Exception {
        server = new FakeAccounting(n -> Tacacs.ACCT_STATUS_SUCCESS);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        long started = System.nanoTime();
        assertThat(run(out, load("--tasks", "4", "--watchdogs", "0", "--rate", "20")))
                .isEqualTo(RadClient.EXIT_OK);
        assertThat((System.nanoTime() - started) / 1_000_000)
                .as("8 records at 20/s: the last one 350 ms after the first")
                .isGreaterThanOrEqualTo(340);
    }

    @Test
    void theSameRunSentAgainIsTheSameRecords() throws Exception {
        server = new FakeAccounting(n -> Tacacs.ACCT_STATUS_SUCCESS);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        String[] run = load("--tasks", "3", "--watchdogs", "1", "--task-prefix", "again", "--start-time", "1765400000");
        assertThat(run(out, run)).isEqualTo(RadClient.EXIT_OK);
        assertThat(run(out, run)).isEqualTo(RadClient.EXIT_OK);
        assertThat(server.bodies).hasSize(18);
        assertThat(server.bodies.stream().distinct())
                .as("the second run: the first one's records")
                .hasSize(9);
        assertThat(server.bodies.getFirst()).contains("start_time=1765400000");
    }

    @Test
    void usageErrors() throws Exception {
        server = new FakeAccounting(n -> Tacacs.ACCT_STATUS_SUCCESS);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        assertThat(run(out, load("--tasks", "0"))).isEqualTo(RadClient.EXIT_USAGE);
        assertThat(run(out, load("--connections", "0"))).isEqualTo(RadClient.EXIT_USAGE);
        assertThat(run(out, load("--watchdogs", "-1"))).isEqualTo(RadClient.EXIT_USAGE);
        assertThat(run(out, load("--start-time", "yesterday"))).isEqualTo(RadClient.EXIT_USAGE);
        assertThat(run(out, load("--start-time", "0"))).isEqualTo(RadClient.EXIT_USAGE);
        assertThat(TacacsLoad.name(Tacacs.ACCT_FLAG_START | Tacacs.ACCT_FLAG_WATCHDOG))
                .isEqualTo("watchdog");
    }
}

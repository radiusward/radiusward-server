/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/**
 * The TACACS+ codec allocates nothing per packet: reveal an obfuscated request, decode its body and arguments, encode
 * and hide the reply, for each of the three services.
 *
 * <p>Runs under Failsafe without the JaCoCo agent so instrumentation cannot distort the numbers.
 */
@Epic("TACACS+")
@Feature("No allocation per packet")
class TacacsAllocationIT {

    private static final com.sun.management.ThreadMXBean THREADS =
            (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();

    private static final int WARMUP = 200_000;
    private static final int MEASURED = 1_000_000;
    private static final byte[] KEY = "tac_plus_key".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] TASK_ID = "task_id".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CMD = "cmd".getBytes(StandardCharsets.US_ASCII);
    private static final byte[][] PERMIT = {"priv-lvl=15".getBytes(StandardCharsets.US_ASCII)};
    private static final byte[] RECORDED = "recorded".getBytes(StandardCharsets.US_ASCII);

    private final TacacsPacket packet = new TacacsPacket();
    private final Obfuscation obfuscation = new Obfuscation();
    private final TacacsEncoder encoder = new TacacsEncoder();
    private final AuthenStart start = new AuthenStart();
    private final AuthorRequest author = new AuthorRequest();
    private final AcctRequest acct = new AcctRequest();
    private final UnsafeBuffer out = new UnsafeBuffer(new byte[1024]);
    private final UnsafeBuffer[] requests = new UnsafeBuffer[3];
    private final byte[][] originals = new byte[3][];
    private long checksum;

    @Test
    void theCodecDoesNotAllocate() {
        TacacsEncoder client = new TacacsEncoder();
        UnsafeBuffer b = new UnsafeBuffer(new byte[1024]);
        byte[] alice = "alice".getBytes(StandardCharsets.US_ASCII);
        byte[] port = "tty0".getBytes(StandardCharsets.US_ASCII);
        byte[] address = "192.0.2.7".getBytes(StandardCharsets.US_ASCII);
        client.header(Tacacs.MINOR_VERSION_ONE, 1, 0, 11);
        keep(
                0,
                b,
                client.authenStart(
                        b,
                        0,
                        Tacacs.AUTHEN_LOGIN,
                        1,
                        Tacacs.AUTHEN_TYPE_PAP,
                        Tacacs.AUTHEN_SVC_LOGIN,
                        alice,
                        port,
                        address,
                        "secret".getBytes(StandardCharsets.US_ASCII)));
        byte[][] command = {
            "service=shell".getBytes(StandardCharsets.US_ASCII),
            "cmd=show".getBytes(StandardCharsets.US_ASCII),
            "cmd-arg=running-config".getBytes(StandardCharsets.US_ASCII)
        };
        client.header(0, 1, 0, 12);
        keep(
                1,
                b,
                client.authorRequest(
                        b,
                        0,
                        Tacacs.AUTHEN_METH_TACACSPLUS,
                        15,
                        Tacacs.AUTHEN_TYPE_ASCII,
                        Tacacs.AUTHEN_SVC_LOGIN,
                        alice,
                        port,
                        address,
                        command,
                        3));
        byte[][] record = {
            "task_id=4321".getBytes(StandardCharsets.US_ASCII),
            "start_time=1765400000".getBytes(StandardCharsets.US_ASCII),
            "service=shell".getBytes(StandardCharsets.US_ASCII)
        };
        client.header(0, 1, 0, 13);
        keep(
                2,
                b,
                client.acctRequest(
                        b,
                        0,
                        Tacacs.ACCT_FLAG_START,
                        Tacacs.AUTHEN_METH_TACACSPLUS,
                        1,
                        Tacacs.AUTHEN_TYPE_ASCII,
                        Tacacs.AUTHEN_SVC_LOGIN,
                        alice,
                        port,
                        address,
                        record,
                        3));

        for (int i = 0; i < WARMUP; i++) {
            handleAll();
        }
        long before = THREADS.getCurrentThreadAllocatedBytes();
        for (int i = 0; i < MEASURED; i++) {
            handleAll();
        }
        long allocated = THREADS.getCurrentThreadAllocatedBytes() - before;

        assertThat(checksum).isNotZero();
        // a few hundred bytes of slack for the measurement itself and JIT bookkeeping
        assertThat(allocated)
                .as("bytes allocated over %d rounds (%.4f per round)", MEASURED, (double) allocated / MEASURED)
                .isLessThan(4096);
    }

    /** Keeps request {@code i} obfuscated, as it arrives over plain TACACS+. */
    private void keep(int i, UnsafeBuffer b, int length) {
        assertThat(packet.wrapRequest(b, 0, length, 1024)).isEqualTo(TacacsStatus.OK);
        obfuscation.apply(packet, b, KEY);
        originals[i] = new byte[length];
        b.getBytes(0, originals[i]);
        requests[i] = new UnsafeBuffer(new byte[length]);
    }

    private void handleAll() {
        for (int i = 0; i < 3; i++) {
            UnsafeBuffer in = requests[i];
            in.putBytes(0, originals[i]); // a fresh obfuscated copy, as a receive would leave it
            handle(in, originals[i].length);
        }
    }

    private void handle(UnsafeBuffer in, int length) {
        if (packet.wrapRequest(in, 0, length, 1024) != TacacsStatus.OK) {
            throw new AssertionError("invalid packet");
        }
        obfuscation.apply(packet, in, KEY);
        int at = packet.bodyOffset();
        int n = packet.bodyLength();
        int reply;
        encoder.header(packet.minorVersion(), packet.sequenceNumber() + 1, 0, packet.sessionId());
        switch (packet.type()) {
            case Tacacs.TYPE_AUTHENTICATION -> {
                check(start.wrap(in, at, n));
                reply = encoder.authenReply(out, 0, Tacacs.AUTHEN_STATUS_PASS, 0, null, null);
                checksum += start.userLength() + start.dataLength();
            }
            case Tacacs.TYPE_AUTHORIZATION -> {
                check(author.wrap(in, at, n));
                reply = encoder.authorResponse(out, 0, Tacacs.AUTHOR_STATUS_PASS_ADD, PERMIT, 1, null, null);
                checksum += author.arguments().find(CMD);
            }
            default -> {
                check(acct.wrap(in, at, n));
                reply = encoder.acctReply(out, 0, Tacacs.ACCT_STATUS_SUCCESS, RECORDED, null);
                checksum += acct.arguments().find(TASK_ID) + 1;
            }
        }
        obfuscation.apply(
                out,
                Tacacs.HEADER_LENGTH,
                reply - Tacacs.HEADER_LENGTH,
                packet.sessionId(),
                packet.version(),
                packet.sequenceNumber() + 1,
                KEY);
        checksum += reply + out.getByte(Tacacs.HEADER_LENGTH);
    }

    private static void check(TacacsStatus status) {
        if (status != TacacsStatus.OK) {
            throw new AssertionError(status);
        }
    }
}

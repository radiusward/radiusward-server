/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.benchmarks;

import io.radiusward.tacacs.codec.AuthorRequest;
import io.radiusward.tacacs.codec.Obfuscation;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsEncoder;
import io.radiusward.tacacs.codec.TacacsPacket;
import io.radiusward.tacacs.codec.TacacsStatus;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import org.agrona.concurrent.UnsafeBuffer;
import org.openjdk.jmh.annotations.Benchmark;
import org.openjdk.jmh.annotations.BenchmarkMode;
import org.openjdk.jmh.annotations.Fork;
import org.openjdk.jmh.annotations.Measurement;
import org.openjdk.jmh.annotations.Mode;
import org.openjdk.jmh.annotations.OutputTimeUnit;
import org.openjdk.jmh.annotations.Scope;
import org.openjdk.jmh.annotations.Setup;
import org.openjdk.jmh.annotations.State;
import org.openjdk.jmh.annotations.Warmup;

/**
 * Throughput of the TACACS+ codec on a command authorization (`show running-config`, ~80 bytes): reveal the
 * obfuscated body, decode it with its arguments, and write and hide the reply.
 */
@State(Scope.Thread)
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = "--add-exports=java.base/jdk.internal.misc=ALL-UNNAMED")
public class TacacsCodecBenchmark {

    private static final byte[] KEY = "tac_plus_key".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CMD = "cmd".getBytes(StandardCharsets.US_ASCII);
    private static final byte[][] PERMIT = {"priv-lvl=15".getBytes(StandardCharsets.US_ASCII)};

    private final TacacsPacket packet = new TacacsPacket();
    private final Obfuscation obfuscation = new Obfuscation();
    private final TacacsEncoder encoder = new TacacsEncoder();
    private final AuthorRequest request = new AuthorRequest();
    private final UnsafeBuffer in = new UnsafeBuffer(new byte[256]);
    private final UnsafeBuffer out = new UnsafeBuffer(new byte[256]);
    private final UnsafeBuffer clear = new UnsafeBuffer(new byte[256]);
    private byte[] hidden;
    private int length;

    @Setup
    public void setUp() {
        byte[][] args = {
            "service=shell".getBytes(StandardCharsets.US_ASCII),
            "cmd=show".getBytes(StandardCharsets.US_ASCII),
            "cmd-arg=running-config".getBytes(StandardCharsets.US_ASCII)
        };
        length = new TacacsEncoder()
                .header(0, 1, 0, 0x1234)
                .authorRequest(
                        in,
                        0,
                        Tacacs.AUTHEN_METH_TACACSPLUS,
                        15,
                        Tacacs.AUTHEN_TYPE_ASCII,
                        Tacacs.AUTHEN_SVC_LOGIN,
                        "alice".getBytes(StandardCharsets.US_ASCII),
                        "tty0".getBytes(StandardCharsets.US_ASCII),
                        "192.0.2.7".getBytes(StandardCharsets.US_ASCII),
                        args,
                        3);
        clear.putBytes(0, in, 0, length);
        packet.wrapRequest(in, 0, length, 4096);
        obfuscation.apply(packet, in, KEY);
        hidden = new byte[length];
        in.getBytes(0, hidden);
    }

    /** Header and body checks with the arguments, on a body in clear (TLS). */
    @Benchmark
    public int decode() {
        packet.wrapRequest(clear, 0, length, 4096);
        request.wrap(clear, packet.bodyOffset(), packet.bodyLength());
        return request.arguments().find(CMD);
    }

    /** A whole plain TACACS+ round: reveal, decode, encode the reply and hide it. */
    @Benchmark
    public int authorizeObfuscated() {
        in.putBytes(0, hidden);
        if (packet.wrapRequest(in, 0, length, 4096) != TacacsStatus.OK) {
            return -1;
        }
        obfuscation.apply(packet, in, KEY);
        request.wrap(in, packet.bodyOffset(), packet.bodyLength());
        int reply = encoder.header(0, 2, 0, packet.sessionId())
                .authorResponse(out, 0, Tacacs.AUTHOR_STATUS_PASS_ADD, PERMIT, 1, null, null);
        obfuscation.apply(
                out, Tacacs.HEADER_LENGTH, reply - Tacacs.HEADER_LENGTH, packet.sessionId(), packet.version(), 2, KEY);
        return reply + request.arguments().find(CMD);
    }
}

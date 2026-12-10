/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.ByteOrder;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.constraints.IntRange;
import net.jqwik.api.constraints.Size;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * Any bytes from a peer: decoding never throws and never reads past what arrived, whatever the header and body
 * claim. Every accessor of a body that wrapped OK stays inside it.
 */
class TacacsFuzzTest {

    private static final int MAX_BODY = 4096;
    private static final byte[] KEY = {'k', 'e', 'y'};

    private final TacacsPacket packet = new TacacsPacket();
    private final Obfuscation obfuscation = new Obfuscation();
    private final AuthenStart start = new AuthenStart();
    private final AuthenContinue authenContinue = new AuthenContinue();
    private final AuthenReply authenReply = new AuthenReply();
    private final AuthorRequest authorRequest = new AuthorRequest();
    private final AuthorResponse authorResponse = new AuthorResponse();
    private final AcctRequest acctRequest = new AcctRequest();
    private final AcctReply acctReply = new AcctReply();

    @Property(tries = 5000)
    void randomBytesNeverThrowNorEscapeTheBuffer(@ForAll @Size(max = 600) byte[] bytes) {
        decodeEverything(bytes, bytes.length);
    }

    /** A plausible header, so the fuzzing reaches the bodies, with random bodies and lengths. */
    @Property(tries = 5000)
    void plausibleHeadersWithRandomBodies(
            @ForAll @IntRange(min = 1, max = 3) int type,
            @ForAll @IntRange(min = 0, max = 1) int minor,
            @ForAll @IntRange(min = 0, max = 255) int seq,
            @ForAll @IntRange(min = 0, max = 5) int flags,
            @ForAll @Size(max = 400) byte[] body,
            @ForAll @IntRange(min = -4, max = 4) int lengthSkew) {
        byte[] bytes = new byte[Tacacs.HEADER_LENGTH + body.length];
        UnsafeBuffer b = new UnsafeBuffer(bytes);
        b.putByte(0, (byte) (0xC0 | minor));
        b.putByte(1, (byte) type);
        b.putByte(2, (byte) seq);
        b.putByte(3, (byte) flags);
        b.putInt(4, 0x5EED, ByteOrder.BIG_ENDIAN);
        b.putInt(8, Math.max(0, body.length + lengthSkew), ByteOrder.BIG_ENDIAN);
        b.putBytes(Tacacs.HEADER_LENGTH, body);
        decodeEverything(bytes, bytes.length);
    }

    private void decodeEverything(byte[] bytes, int length) {
        // a copy in a buffer of exactly what arrived: reading past it throws IndexOutOfBoundsException
        UnsafeBuffer in = new UnsafeBuffer(bytes.clone(), 0, length);
        for (int asReply = 0; asReply < 2; asReply++) {
            TacacsStatus status = asReply == 0
                    ? packet.wrapRequest(in, 0, length, MAX_BODY)
                    : packet.wrapReply(in, 0, length, MAX_BODY);
            if (status != TacacsStatus.OK) {
                continue;
            }
            assertThat(packet.length()).isLessThanOrEqualTo(length);
            obfuscation.apply(packet, in, KEY);
            int at = packet.bodyOffset();
            int n = packet.bodyLength();
            int end = at + n;
            if (start.wrap(in, at, n) == TacacsStatus.OK) {
                assertThat(start.dataOffset() + start.dataLength()).isEqualTo(end);
            }
            if (authenContinue.wrap(in, at, n) == TacacsStatus.OK) {
                assertThat(authenContinue.dataOffset() + authenContinue.dataLength())
                        .isEqualTo(end);
            }
            if (authenReply.wrap(in, at, n) == TacacsStatus.OK) {
                assertThat(authenReply.dataOffset() + authenReply.dataLength()).isEqualTo(end);
            }
            if (acctReply.wrap(in, at, n) == TacacsStatus.OK) {
                assertThat(acctReply.dataOffset() + acctReply.dataLength()).isEqualTo(end);
            }
            if (authorRequest.wrap(in, at, n) == TacacsStatus.OK) {
                argumentsInside(authorRequest.arguments(), end);
                assertThat(authorRequest.remoteAddressOffset() + authorRequest.remoteAddressLength())
                        .isLessThanOrEqualTo(end);
            }
            if (acctRequest.wrap(in, at, n) == TacacsStatus.OK) {
                argumentsInside(acctRequest.arguments(), end);
                assertThat(acctRequest.remoteAddressOffset() + acctRequest.remoteAddressLength())
                        .isLessThanOrEqualTo(end);
            }
            if (authorResponse.wrap(in, at, n) == TacacsStatus.OK) {
                argumentsInside(authorResponse.arguments(), end);
                assertThat(authorResponse.dataOffset() + authorResponse.dataLength())
                        .isLessThanOrEqualTo(end);
            }
        }
    }

    private static void argumentsInside(Arguments args, int end) {
        for (int i = 0; i < args.count(); i++) {
            assertThat(args.offset(i) + args.length(i)).isLessThanOrEqualTo(end);
            assertThat(args.nameLength(i)).isPositive();
            assertThat(args.valueLength(i)).isNotNegative();
            args.mandatory(i);
        }
    }
}

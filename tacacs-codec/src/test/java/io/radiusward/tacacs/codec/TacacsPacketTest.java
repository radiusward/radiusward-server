/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import static org.assertj.core.api.Assertions.assertThat;

import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/** The header of RFC 8907 §4.1 and its checks. */
class TacacsPacketTest {

    private static UnsafeBuffer header(int version, int type, int seq, int flags, int session, long bodyLength) {
        UnsafeBuffer b = new UnsafeBuffer(new byte[64]);
        b.putByte(0, (byte) version);
        b.putByte(1, (byte) type);
        b.putByte(2, (byte) seq);
        b.putByte(3, (byte) flags);
        b.putInt(4, session, java.nio.ByteOrder.BIG_ENDIAN);
        b.putInt(8, (int) bodyLength, java.nio.ByteOrder.BIG_ENDIAN);
        return b;
    }

    @Test
    void theFieldsAreWhereRfc8907PutsThem() {
        UnsafeBuffer b = header(0xC1, Tacacs.TYPE_AUTHORIZATION, 3, 0x05, 0x01020304, 20);
        TacacsPacket p = new TacacsPacket();
        assertThat(p.wrapRequest(b, 0, 64, 1024)).isEqualTo(TacacsStatus.OK);
        assertThat(p.version()).isEqualTo(0xC1);
        assertThat(p.majorVersion()).isEqualTo(0xC);
        assertThat(p.minorVersion()).isEqualTo(1);
        assertThat(p.type()).isEqualTo(Tacacs.TYPE_AUTHORIZATION);
        assertThat(p.sequenceNumber()).isEqualTo(3);
        assertThat(p.unencrypted()).isTrue();
        assertThat(p.singleConnect()).isTrue();
        assertThat(p.sessionId()).isEqualTo(0x01020304);
        assertThat(p.bodyLength()).isEqualTo(20);
        assertThat(p.bodyOffset()).isEqualTo(12);
        assertThat(p.length()).isEqualTo(32);
        assertThat(TacacsPacket.packetLength(b, 0, 12)).isEqualTo(32);
        assertThat(TacacsPacket.packetLength(b, 0, 11)).as("header incomplete").isEqualTo(-1);
    }

    @Test
    void everyBadHeaderHasItsStatus() {
        TacacsPacket p = new TacacsPacket();
        assertThat(p.wrapRequest(header(0xC0, 1, 1, 0, 1, 0), 0, 11, 1024)).isEqualTo(TacacsStatus.TOO_SHORT);
        assertThat(p.wrapRequest(header(0xB0, 1, 1, 0, 1, 0), 0, 12, 1024)).isEqualTo(TacacsStatus.BAD_VERSION);
        assertThat(p.wrapRequest(header(0xC2, 1, 1, 0, 1, 0), 0, 12, 1024))
                .as("minor version 2")
                .isEqualTo(TacacsStatus.BAD_VERSION);
        assertThat(p.wrapRequest(header(0xC0, 0, 1, 0, 1, 0), 0, 12, 1024)).isEqualTo(TacacsStatus.BAD_TYPE);
        assertThat(p.wrapRequest(header(0xC0, 4, 1, 0, 1, 0), 0, 12, 1024)).isEqualTo(TacacsStatus.BAD_TYPE);
        assertThat(p.wrapRequest(header(0xC0, 1, 2, 0, 1, 0), 0, 12, 1024))
                .as("even from a client")
                .isEqualTo(TacacsStatus.BAD_SEQUENCE);
        assertThat(p.wrapRequest(header(0xC0, 1, 0, 0, 1, 0), 0, 12, 1024)).isEqualTo(TacacsStatus.BAD_SEQUENCE);
        assertThat(p.wrapReply(header(0xC0, 1, 1, 0, 1, 0), 0, 12, 1024))
                .as("odd from a server")
                .isEqualTo(TacacsStatus.BAD_SEQUENCE);
        assertThat(p.wrapReply(header(0xC0, 1, 2, 0, 1, 0), 0, 12, 1024)).isEqualTo(TacacsStatus.OK);
        assertThat(p.wrapRequest(header(0xC0, 1, 1, 0, 1, 2048), 0, 64, 1024)).isEqualTo(TacacsStatus.TOO_LONG);
        assertThat(p.wrapRequest(header(0xC0, 1, 1, 0, 1, 0xFFFF_FFFFL), 0, 64, Integer.MAX_VALUE))
                .as("a length past int")
                .isEqualTo(TacacsStatus.TOO_LONG);
        assertThat(p.wrapRequest(header(0xC0, 1, 1, 0, 1, 40), 0, 30, 1024)).isEqualTo(TacacsStatus.TRUNCATED);
    }
}

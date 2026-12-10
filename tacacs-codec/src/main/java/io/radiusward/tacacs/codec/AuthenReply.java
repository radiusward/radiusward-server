/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import java.nio.ByteOrder;
import org.agrona.DirectBuffer;

/** An authentication REPLY (RFC 8907 §5.2), as a client reads it: status, flags, the server's message and data. */
public final class AuthenReply {

    private static final int FIXED = 6;

    private DirectBuffer buffer;
    private int offset;

    public TacacsStatus wrap(DirectBuffer buffer, int offset, int length) {
        this.buffer = buffer;
        this.offset = offset;
        if (length < FIXED || FIXED + serverMessageLength() + dataLength() != length) {
            return TacacsStatus.MALFORMED_BODY;
        }
        return TacacsStatus.OK;
    }

    public int status() {
        return buffer.getByte(offset) & 0xFF;
    }

    public int flags() {
        return buffer.getByte(offset + 1) & 0xFF;
    }

    public boolean noEcho() {
        return (flags() & Tacacs.REPLY_FLAG_NOECHO) != 0;
    }

    public int serverMessageLength() {
        return buffer.getShort(offset + 2, ByteOrder.BIG_ENDIAN) & 0xFFFF;
    }

    public int dataLength() {
        return buffer.getShort(offset + 4, ByteOrder.BIG_ENDIAN) & 0xFFFF;
    }

    public int serverMessageOffset() {
        return offset + FIXED;
    }

    public int dataOffset() {
        return serverMessageOffset() + serverMessageLength();
    }

    public DirectBuffer buffer() {
        return buffer;
    }
}

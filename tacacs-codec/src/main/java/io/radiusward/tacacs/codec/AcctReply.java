/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import java.nio.ByteOrder;
import org.agrona.DirectBuffer;

/** An accounting REPLY (RFC 8907 §7.2), as a client reads it: the server's message, data and status. */
public final class AcctReply {

    private static final int FIXED = 5;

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

    public int serverMessageLength() {
        return buffer.getShort(offset, ByteOrder.BIG_ENDIAN) & 0xFFFF;
    }

    public int dataLength() {
        return buffer.getShort(offset + 2, ByteOrder.BIG_ENDIAN) & 0xFFFF;
    }

    public int status() {
        return buffer.getByte(offset + 4) & 0xFF;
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

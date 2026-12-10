/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import java.nio.ByteOrder;
import org.agrona.DirectBuffer;

/**
 * An authorization RESPONSE (RFC 8907 §6.2), as a client reads it: permit (adding to or replacing the request's
 * arguments) or deny, the arguments, the server's message and data.
 */
public final class AuthorResponse {

    private static final int FIXED = 6;

    private final Arguments arguments = new Arguments();
    private DirectBuffer buffer;
    private int offset;

    public TacacsStatus wrap(DirectBuffer buffer, int offset, int length) {
        this.buffer = buffer;
        this.offset = offset;
        if (length < FIXED || length < FIXED + argumentCount()) {
            return TacacsStatus.MALFORMED_BODY;
        }
        int end = offset + length;
        int argsAt = dataOffset() + dataLength();
        if (argsAt > end) {
            return TacacsStatus.MALFORMED_BODY;
        }
        TacacsStatus status = arguments.read(buffer, argumentCount(), offset + FIXED, argsAt, end);
        if (status != TacacsStatus.OK) {
            return status;
        }
        int used = arguments.count() == 0 ? argsAt : arguments.end();
        return used == end ? TacacsStatus.OK : TacacsStatus.MALFORMED_BODY;
    }

    public int status() {
        return buffer.getByte(offset) & 0xFF;
    }

    int argumentCount() {
        return buffer.getByte(offset + 1) & 0xFF;
    }

    public int serverMessageLength() {
        return buffer.getShort(offset + 2, ByteOrder.BIG_ENDIAN) & 0xFFFF;
    }

    public int dataLength() {
        return buffer.getShort(offset + 4, ByteOrder.BIG_ENDIAN) & 0xFFFF;
    }

    public int serverMessageOffset() {
        return offset + FIXED + argumentCount();
    }

    public int dataOffset() {
        return serverMessageOffset() + serverMessageLength();
    }

    public Arguments arguments() {
        return arguments;
    }

    public DirectBuffer buffer() {
        return buffer;
    }
}

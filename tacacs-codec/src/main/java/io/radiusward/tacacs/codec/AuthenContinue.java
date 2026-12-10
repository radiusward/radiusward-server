/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import java.nio.ByteOrder;
import org.agrona.DirectBuffer;

/**
 * An authentication CONTINUE (RFC 8907 §5.3): what the user typed after a GETUSER, GETPASS or GETDATA, or an abort.
 */
public final class AuthenContinue {

    private static final int FIXED = 5;

    private DirectBuffer buffer;
    private int offset;

    public TacacsStatus wrap(DirectBuffer buffer, int offset, int length) {
        this.buffer = buffer;
        this.offset = offset;
        if (length < FIXED || FIXED + userMessageLength() + dataLength() != length) {
            return TacacsStatus.MALFORMED_BODY;
        }
        return TacacsStatus.OK;
    }

    public int userMessageLength() {
        return buffer.getShort(offset, ByteOrder.BIG_ENDIAN) & 0xFFFF;
    }

    public int dataLength() {
        return buffer.getShort(offset + 2, ByteOrder.BIG_ENDIAN) & 0xFFFF;
    }

    public int flags() {
        return buffer.getByte(offset + 4) & 0xFF;
    }

    /** The client gives up the login. */
    public boolean abort() {
        return (flags() & Tacacs.CONTINUE_FLAG_ABORT) != 0;
    }

    public int userMessageOffset() {
        return offset + FIXED;
    }

    public int dataOffset() {
        return userMessageOffset() + userMessageLength();
    }

    public DirectBuffer buffer() {
        return buffer;
    }
}

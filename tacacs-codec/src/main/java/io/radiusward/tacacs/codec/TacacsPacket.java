/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import java.nio.ByteOrder;
import org.agrona.DirectBuffer;

/**
 * A TACACS+ packet's 12-byte header (RFC 8907 §4.1) over a buffer, without copying: version, type, sequence number,
 * flags, session id and the length of the body that follows. One per connection or thread, wrapped again for each
 * packet; it allocates nothing.
 */
public final class TacacsPacket {

    private DirectBuffer buffer;
    private int offset;

    /**
     * A packet a client sent: an odd sequence number. {@code length} is how many bytes arrived from {@code offset},
     * at least the whole packet; {@code maxBody} the longest body accepted.
     */
    public TacacsStatus wrapRequest(DirectBuffer buffer, int offset, int length, int maxBody) {
        return wrap(buffer, offset, length, maxBody, true);
    }

    /** A packet a server sent: an even sequence number. */
    public TacacsStatus wrapReply(DirectBuffer buffer, int offset, int length, int maxBody) {
        return wrap(buffer, offset, length, maxBody, false);
    }

    private TacacsStatus wrap(DirectBuffer buffer, int offset, int length, int maxBody, boolean fromClient) {
        this.buffer = buffer;
        this.offset = offset;
        if (length < Tacacs.HEADER_LENGTH) {
            return TacacsStatus.TOO_SHORT;
        }
        if (majorVersion() != Tacacs.MAJOR_VERSION
                || (minorVersion() != Tacacs.MINOR_VERSION_DEFAULT && minorVersion() != Tacacs.MINOR_VERSION_ONE)) {
            return TacacsStatus.BAD_VERSION;
        }
        int type = type();
        if (type != Tacacs.TYPE_AUTHENTICATION && type != Tacacs.TYPE_AUTHORIZATION && type != Tacacs.TYPE_ACCOUNTING) {
            return TacacsStatus.BAD_TYPE;
        }
        int seq = sequenceNumber();
        if (seq == 0 || ((seq & 1) == 1) != fromClient) {
            return TacacsStatus.BAD_SEQUENCE;
        }
        long body = bodyLengthUnsigned();
        if (body > maxBody) {
            return TacacsStatus.TOO_LONG;
        }
        if (Tacacs.HEADER_LENGTH + body > length) {
            return TacacsStatus.TRUNCATED;
        }
        return TacacsStatus.OK;
    }

    /**
     * The length of a whole packet from its header, once 12 bytes have arrived: how much to wait for on a stream;
     * -1 when the header is not complete yet.
     */
    public static long packetLength(DirectBuffer buffer, int offset, int available) {
        if (available < Tacacs.HEADER_LENGTH) {
            return -1;
        }
        return Tacacs.HEADER_LENGTH + (buffer.getInt(offset + 8, ByteOrder.BIG_ENDIAN) & 0xFFFF_FFFFL);
    }

    public DirectBuffer buffer() {
        return buffer;
    }

    public int offset() {
        return offset;
    }

    /** The whole version byte, major and minor, as the obfuscation pad uses it. */
    public int version() {
        return buffer.getByte(offset) & 0xFF;
    }

    public int majorVersion() {
        return version() >>> 4;
    }

    public int minorVersion() {
        return version() & 0x0F;
    }

    public int type() {
        return buffer.getByte(offset + 1) & 0xFF;
    }

    public int sequenceNumber() {
        return buffer.getByte(offset + 2) & 0xFF;
    }

    public int flags() {
        return buffer.getByte(offset + 3) & 0xFF;
    }

    public boolean unencrypted() {
        return (flags() & Tacacs.FLAG_UNENCRYPTED) != 0;
    }

    public boolean singleConnect() {
        return (flags() & Tacacs.FLAG_SINGLE_CONNECT) != 0;
    }

    public int sessionId() {
        return buffer.getInt(offset + 4, ByteOrder.BIG_ENDIAN);
    }

    /** The body's length; after a successful wrap at most the configured maximum, so it fits an int. */
    public int bodyLength() {
        return (int) bodyLengthUnsigned();
    }

    private long bodyLengthUnsigned() {
        return buffer.getInt(offset + 8, ByteOrder.BIG_ENDIAN) & 0xFFFF_FFFFL;
    }

    public int bodyOffset() {
        return offset + Tacacs.HEADER_LENGTH;
    }

    /** The whole packet's length, header and body. */
    public int length() {
        return Tacacs.HEADER_LENGTH + bodyLength();
    }
}

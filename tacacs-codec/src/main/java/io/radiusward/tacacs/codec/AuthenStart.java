/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import org.agrona.DirectBuffer;

/**
 * An authentication START (RFC 8907 §5.1), the first packet of a login: action, privilege level, authentication type
 * and service, then the user, port, remote address and data (a PAP password, a CHAP response, empty for ASCII).
 */
public final class AuthenStart {

    private static final int FIXED = 8;

    private DirectBuffer buffer;
    private int offset;

    /** The body of a revealed packet: {@code offset} and {@code length} from {@link TacacsPacket}. */
    public TacacsStatus wrap(DirectBuffer buffer, int offset, int length) {
        this.buffer = buffer;
        this.offset = offset;
        if (length < FIXED || FIXED + userLength() + portLength() + remoteAddressLength() + dataLength() != length) {
            return TacacsStatus.MALFORMED_BODY;
        }
        return TacacsStatus.OK;
    }

    private int u8(int at) {
        return buffer.getByte(offset + at) & 0xFF;
    }

    public int action() {
        return u8(0);
    }

    public int privilegeLevel() {
        return u8(1);
    }

    public int authenticationType() {
        return u8(2);
    }

    public int authenticationService() {
        return u8(3);
    }

    /**
     * The minor version a START of this authentication type is sent with (§5.4.2): 1 for PAP, CHAP and MS-CHAP, 0 for
     * ASCII and the rest; a START sent with another is answered with an error.
     */
    public int expectedMinorVersion() {
        int type = authenticationType();
        return type == Tacacs.AUTHEN_TYPE_PAP
                        || type == Tacacs.AUTHEN_TYPE_CHAP
                        || type == Tacacs.AUTHEN_TYPE_MSCHAP
                        || type == Tacacs.AUTHEN_TYPE_MSCHAPV2
                ? Tacacs.MINOR_VERSION_ONE
                : Tacacs.MINOR_VERSION_DEFAULT;
    }

    public int userLength() {
        return u8(4);
    }

    public int portLength() {
        return u8(5);
    }

    public int remoteAddressLength() {
        return u8(6);
    }

    public int dataLength() {
        return u8(7);
    }

    public int userOffset() {
        return offset + FIXED;
    }

    public int portOffset() {
        return userOffset() + userLength();
    }

    public int remoteAddressOffset() {
        return portOffset() + portLength();
    }

    public int dataOffset() {
        return remoteAddressOffset() + remoteAddressLength();
    }

    public DirectBuffer buffer() {
        return buffer;
    }
}

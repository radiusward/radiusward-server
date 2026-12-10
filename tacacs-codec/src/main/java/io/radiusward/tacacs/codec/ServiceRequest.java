/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import org.agrona.DirectBuffer;

/**
 * The fields an authorization request and an accounting request share (RFC 8907 §6.1, §7.1): how the user was
 * authenticated, privilege level, type and service, user, port, remote address and the arguments; the accounting
 * request has its flags in front.
 */
public abstract sealed class ServiceRequest permits AuthorRequest, AcctRequest {

    private final int start; // the first shared field: after the accounting flags
    private final Arguments arguments = new Arguments();
    DirectBuffer buffer;
    int offset;

    ServiceRequest(int start) {
        this.start = start;
    }

    /** The body of a revealed packet: {@code offset} and {@code length} from {@link TacacsPacket}. */
    public TacacsStatus wrap(DirectBuffer buffer, int offset, int length) {
        this.buffer = buffer;
        this.offset = offset;
        int fixed = start + 8;
        if (length < fixed || length < fixed + argumentCount()) {
            return TacacsStatus.MALFORMED_BODY;
        }
        int end = offset + length;
        int argsAt = userOffset() + userLength() + portLength() + remoteAddressLength();
        if (argsAt > end) {
            return TacacsStatus.MALFORMED_BODY;
        }
        TacacsStatus status = arguments.read(buffer, argumentCount(), offset + fixed, argsAt, end);
        if (status != TacacsStatus.OK) {
            return status;
        }
        int used = arguments.count() == 0 ? argsAt : arguments.end();
        return used == end ? TacacsStatus.OK : TacacsStatus.MALFORMED_BODY;
    }

    int u8(int at) {
        return buffer.getByte(offset + at) & 0xFF;
    }

    public int authenticationMethod() {
        return u8(start);
    }

    public int privilegeLevel() {
        return u8(start + 1);
    }

    public int authenticationType() {
        return u8(start + 2);
    }

    public int authenticationService() {
        return u8(start + 3);
    }

    public int userLength() {
        return u8(start + 4);
    }

    public int portLength() {
        return u8(start + 5);
    }

    public int remoteAddressLength() {
        return u8(start + 6);
    }

    int argumentCount() {
        return u8(start + 7);
    }

    public int userOffset() {
        return offset + start + 8 + argumentCount();
    }

    public int portOffset() {
        return userOffset() + userLength();
    }

    public int remoteAddressOffset() {
        return portOffset() + portLength();
    }

    public Arguments arguments() {
        return arguments;
    }

    public DirectBuffer buffer() {
        return buffer;
    }
}

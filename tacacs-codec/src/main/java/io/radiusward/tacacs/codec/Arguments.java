/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import org.agrona.DirectBuffer;

/**
 * The arguments of an authorization request or response or an accounting request (RFC 8907 §6.1): each
 * {@code name=value} (mandatory) or {@code name*value} (optional), the name up to the first separator. Offsets into the
 * buffer, nothing copied; room for the most a packet can carry, so reading allocates nothing.
 */
public final class Arguments {

    private final int[] offsets = new int[Tacacs.MAX_ARGUMENTS];
    private final int[] lengths = new int[Tacacs.MAX_ARGUMENTS];
    private final int[] names = new int[Tacacs.MAX_ARGUMENTS];
    private DirectBuffer buffer;
    private int count;

    /**
     * Reads {@code count} arguments: their one-byte lengths at {@code lengthsAt}, their bytes from {@code argsAt}.
     *
     * @return {@link TacacsStatus#OK}, {@link TacacsStatus#MALFORMED_BODY} when they run past {@code end}, or
     *     {@link TacacsStatus#BAD_ARGUMENT}
     */
    TacacsStatus read(DirectBuffer buffer, int count, int lengthsAt, int argsAt, int end) {
        this.buffer = buffer;
        this.count = 0;
        int at = argsAt;
        for (int i = 0; i < count; i++) {
            int length = buffer.getByte(lengthsAt + i) & 0xFF;
            if (at + length > end) {
                return TacacsStatus.MALFORMED_BODY;
            }
            int name = -1;
            for (int j = 0; j < length && name < 0; j++) {
                byte b = buffer.getByte(at + j);
                if (b == Tacacs.MANDATORY || b == Tacacs.OPTIONAL) {
                    name = j;
                }
            }
            if (name <= 0) {
                return TacacsStatus.BAD_ARGUMENT; // no separator, or an empty name
            }
            offsets[i] = at;
            lengths[i] = length;
            names[i] = name;
            at += length;
        }
        this.count = count;
        return TacacsStatus.OK;
    }

    /** Where the arguments end: the next field's offset. */
    int end() {
        return count == 0 ? -1 : offsets[count - 1] + lengths[count - 1];
    }

    public int count() {
        return count;
    }

    /** The whole argument, {@code name=value}. */
    public int offset(int i) {
        return offsets[i];
    }

    public int length(int i) {
        return lengths[i];
    }

    public int nameLength(int i) {
        return names[i];
    }

    /** {@code name=value}, not {@code name*value}. */
    public boolean mandatory(int i) {
        return buffer.getByte(offsets[i] + names[i]) == Tacacs.MANDATORY;
    }

    public int valueOffset(int i) {
        return offsets[i] + names[i] + 1;
    }

    public int valueLength(int i) {
        return lengths[i] - names[i] - 1;
    }

    /** Whether argument {@code i}'s name is {@code name} (ASCII bytes), without allocating. */
    public boolean nameIs(int i, byte[] name) {
        if (names[i] != name.length) {
            return false;
        }
        for (int j = 0; j < name.length; j++) {
            if (buffer.getByte(offsets[i] + j) != name[j]) {
                return false;
            }
        }
        return true;
    }

    /** The first argument named {@code name}, or -1. */
    public int find(byte[] name) {
        for (int i = 0; i < count; i++) {
            if (nameIs(i, name)) {
                return i;
            }
        }
        return -1;
    }
}

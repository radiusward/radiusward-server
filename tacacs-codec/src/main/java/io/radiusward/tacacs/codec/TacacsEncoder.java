/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import java.nio.ByteOrder;
import org.agrona.DirectBuffer;
import org.agrona.MutableDirectBuffer;

/**
 * Writes TACACS+ packets (RFC 8907): the header set with {@link #header}, then one body, in clear. Plain TACACS+ hides
 * the body afterwards with {@link Obfuscation}; over TLS it stays clear with {@link Tacacs#FLAG_UNENCRYPTED}. Fields
 * are {@code byte[]} the caller keeps and reuses ({@code null}: empty), so writing allocates nothing. A field longer than
 * its length field holds, or more than 255 arguments, makes a method return -1 and write nothing usable.
 */
public final class TacacsEncoder {

    private static final byte[] NONE = new byte[0];

    private int version = Tacacs.MAJOR_VERSION << 4;
    private int sequenceNumber;
    private int flags;
    private int sessionId;

    /** The header of the next packet: its minor version, sequence number, flags and session id. */
    public TacacsEncoder header(int minorVersion, int sequenceNumber, int flags, int sessionId) {
        this.version = (Tacacs.MAJOR_VERSION << 4) | (minorVersion & 0x0F);
        this.sequenceNumber = sequenceNumber;
        this.flags = flags;
        this.sessionId = sessionId;
        return this;
    }

    /** An authentication START (§5.1); returns the packet's length. */
    public int authenStart(
            MutableDirectBuffer out,
            int offset,
            int action,
            int privilegeLevel,
            int type,
            int service,
            byte[] user,
            byte[] port,
            byte[] remoteAddress,
            byte[] data) {
        user = orNone(user);
        port = orNone(port);
        remoteAddress = orNone(remoteAddress);
        data = orNone(data);
        if (!fits8(user) || !fits8(port) || !fits8(remoteAddress) || !fits8(data)) {
            return -1;
        }
        int b = offset + Tacacs.HEADER_LENGTH;
        out.putByte(b, (byte) action);
        out.putByte(b + 1, (byte) privilegeLevel);
        out.putByte(b + 2, (byte) type);
        out.putByte(b + 3, (byte) service);
        out.putByte(b + 4, (byte) user.length);
        out.putByte(b + 5, (byte) port.length);
        out.putByte(b + 6, (byte) remoteAddress.length);
        out.putByte(b + 7, (byte) data.length);
        int at = put(out, put(out, put(out, put(out, b + 8, user), port), remoteAddress), data);
        return finish(out, offset, Tacacs.TYPE_AUTHENTICATION, at);
    }

    /** An authentication REPLY (§5.2). */
    public int authenReply(
            MutableDirectBuffer out, int offset, int status, int replyFlags, byte[] serverMessage, byte[] data) {
        serverMessage = orNone(serverMessage);
        data = orNone(data);
        if (serverMessage.length > 0xFFFF || data.length > 0xFFFF) {
            return -1;
        }
        int b = offset + Tacacs.HEADER_LENGTH;
        out.putByte(b, (byte) status);
        out.putByte(b + 1, (byte) replyFlags);
        out.putShort(b + 2, (short) serverMessage.length, ByteOrder.BIG_ENDIAN);
        out.putShort(b + 4, (short) data.length, ByteOrder.BIG_ENDIAN);
        int at = put(out, put(out, b + 6, serverMessage), data);
        return finish(out, offset, Tacacs.TYPE_AUTHENTICATION, at);
    }

    /**
     * An authentication REPLY (§5.2) without data whose server message is a part of a buffer, such as a RADIUS
     * Reply-Message: nothing to copy into an array first.
     */
    public int authenReply(
            MutableDirectBuffer out,
            int offset,
            int status,
            int replyFlags,
            DirectBuffer serverMessage,
            int messageOffset,
            int messageLength) {
        if (messageLength < 0 || messageLength > 0xFFFF) {
            return -1;
        }
        int b = offset + Tacacs.HEADER_LENGTH;
        out.putByte(b, (byte) status);
        out.putByte(b + 1, (byte) replyFlags);
        out.putShort(b + 2, (short) messageLength, ByteOrder.BIG_ENDIAN);
        out.putShort(b + 4, (short) 0, ByteOrder.BIG_ENDIAN);
        out.putBytes(b + 6, serverMessage, messageOffset, messageLength);
        return finish(out, offset, Tacacs.TYPE_AUTHENTICATION, b + 6 + messageLength);
    }

    /** An authentication CONTINUE (§5.3). */
    public int authenContinue(MutableDirectBuffer out, int offset, byte[] userMessage, byte[] data, boolean abort) {
        userMessage = orNone(userMessage);
        data = orNone(data);
        if (userMessage.length > 0xFFFF || data.length > 0xFFFF) {
            return -1;
        }
        int b = offset + Tacacs.HEADER_LENGTH;
        out.putShort(b, (short) userMessage.length, ByteOrder.BIG_ENDIAN);
        out.putShort(b + 2, (short) data.length, ByteOrder.BIG_ENDIAN);
        out.putByte(b + 4, (byte) (abort ? Tacacs.CONTINUE_FLAG_ABORT : 0));
        int at = put(out, put(out, b + 5, userMessage), data);
        return finish(out, offset, Tacacs.TYPE_AUTHENTICATION, at);
    }

    /** An authorization REQUEST (§6.1): the first {@code count} of {@code args}, each {@code name=value}. */
    public int authorRequest(
            MutableDirectBuffer out,
            int offset,
            int method,
            int privilegeLevel,
            int type,
            int service,
            byte[] user,
            byte[] port,
            byte[] remoteAddress,
            byte[][] args,
            int count) {
        int at = serviceRequest(
                out,
                offset + Tacacs.HEADER_LENGTH,
                method,
                privilegeLevel,
                type,
                service,
                user,
                port,
                remoteAddress,
                args,
                count);
        return at < 0 ? -1 : finish(out, offset, Tacacs.TYPE_AUTHORIZATION, at);
    }

    /** An accounting REQUEST (§7.1) with its START, STOP or WATCHDOG flags. */
    public int acctRequest(
            MutableDirectBuffer out,
            int offset,
            int acctFlags,
            int method,
            int privilegeLevel,
            int type,
            int service,
            byte[] user,
            byte[] port,
            byte[] remoteAddress,
            byte[][] args,
            int count) {
        out.putByte(offset + Tacacs.HEADER_LENGTH, (byte) acctFlags);
        int at = serviceRequest(
                out,
                offset + Tacacs.HEADER_LENGTH + 1,
                method,
                privilegeLevel,
                type,
                service,
                user,
                port,
                remoteAddress,
                args,
                count);
        return at < 0 ? -1 : finish(out, offset, Tacacs.TYPE_ACCOUNTING, at);
    }

    private static int serviceRequest(
            MutableDirectBuffer out,
            int b,
            int method,
            int privilegeLevel,
            int type,
            int service,
            byte[] user,
            byte[] port,
            byte[] remoteAddress,
            byte[][] args,
            int count) {
        user = orNone(user);
        port = orNone(port);
        remoteAddress = orNone(remoteAddress);
        if (!fits8(user) || !fits8(port) || !fits8(remoteAddress) || !argumentsFit(args, count)) {
            return -1;
        }
        out.putByte(b, (byte) method);
        out.putByte(b + 1, (byte) privilegeLevel);
        out.putByte(b + 2, (byte) type);
        out.putByte(b + 3, (byte) service);
        out.putByte(b + 4, (byte) user.length);
        out.putByte(b + 5, (byte) port.length);
        out.putByte(b + 6, (byte) remoteAddress.length);
        out.putByte(b + 7, (byte) count);
        for (int i = 0; i < count; i++) {
            out.putByte(b + 8 + i, (byte) args[i].length);
        }
        int at = put(out, put(out, put(out, b + 8 + count, user), port), remoteAddress);
        for (int i = 0; i < count; i++) {
            at = put(out, at, args[i]);
        }
        return at;
    }

    /** An authorization RESPONSE (§6.2): the first {@code count} of {@code args}, the server's message and data. */
    public int authorResponse(
            MutableDirectBuffer out,
            int offset,
            int status,
            byte[][] args,
            int count,
            byte[] serverMessage,
            byte[] data) {
        serverMessage = orNone(serverMessage);
        data = orNone(data);
        if (!argumentsFit(args, count) || serverMessage.length > 0xFFFF || data.length > 0xFFFF) {
            return -1;
        }
        int b = offset + Tacacs.HEADER_LENGTH;
        out.putByte(b, (byte) status);
        out.putByte(b + 1, (byte) count);
        out.putShort(b + 2, (short) serverMessage.length, ByteOrder.BIG_ENDIAN);
        out.putShort(b + 4, (short) data.length, ByteOrder.BIG_ENDIAN);
        for (int i = 0; i < count; i++) {
            out.putByte(b + 6 + i, (byte) args[i].length);
        }
        int at = put(out, put(out, b + 6 + count, serverMessage), data);
        for (int i = 0; i < count; i++) {
            at = put(out, at, args[i]);
        }
        return finish(out, offset, Tacacs.TYPE_AUTHORIZATION, at);
    }

    /** An accounting REPLY (§7.2). */
    public int acctReply(MutableDirectBuffer out, int offset, int status, byte[] serverMessage, byte[] data) {
        serverMessage = orNone(serverMessage);
        data = orNone(data);
        if (serverMessage.length > 0xFFFF || data.length > 0xFFFF) {
            return -1;
        }
        int b = offset + Tacacs.HEADER_LENGTH;
        out.putShort(b, (short) serverMessage.length, ByteOrder.BIG_ENDIAN);
        out.putShort(b + 2, (short) data.length, ByteOrder.BIG_ENDIAN);
        out.putByte(b + 4, (byte) status);
        int at = put(out, put(out, b + 5, serverMessage), data);
        return finish(out, offset, Tacacs.TYPE_ACCOUNTING, at);
    }

    /** The header in front of a body that ends at {@code end}; the packet's length. */
    private int finish(MutableDirectBuffer out, int offset, int type, int end) {
        out.putByte(offset, (byte) version);
        out.putByte(offset + 1, (byte) type);
        out.putByte(offset + 2, (byte) sequenceNumber);
        out.putByte(offset + 3, (byte) flags);
        out.putInt(offset + 4, sessionId, ByteOrder.BIG_ENDIAN);
        out.putInt(offset + 8, end - offset - Tacacs.HEADER_LENGTH, ByteOrder.BIG_ENDIAN);
        return end - offset;
    }

    private static int put(MutableDirectBuffer out, int at, byte[] bytes) {
        out.putBytes(at, bytes);
        return at + bytes.length;
    }

    private static byte[] orNone(byte[] bytes) {
        return bytes == null ? NONE : bytes;
    }

    /** A field whose length is one byte (not varargs: that would allocate an array per call). */
    private static boolean fits8(byte[] field) {
        return field.length <= 0xFF;
    }

    private static boolean argumentsFit(byte[][] args, int count) {
        if (count < 0 || count > Tacacs.MAX_ARGUMENTS || (count > 0 && (args == null || args.length < count))) {
            return false;
        }
        for (int i = 0; i < count; i++) {
            if (args[i].length > 0xFF) {
                return false;
            }
        }
        return true;
    }
}

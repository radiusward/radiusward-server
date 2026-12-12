/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import java.security.DigestException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import org.agrona.MutableDirectBuffer;

/**
 * The body obfuscation of plain TACACS+ (RFC 8907 §4.5): the body XORed with a pad of MD5 blocks, the first
 * {@code MD5(session_id, key, version, seq_no)}, each next one also over the block before it. The same operation hides
 * and reveals a body. Not used over TLS (RFC 9887). Allocates nothing: one digest and its scratch reused; not
 * thread-safe, one per connection thread.
 */
public final class Obfuscation {

    private static final int BLOCK = 16;

    // kept, not made local (S9428): a digest per packet would allocate on the hot path
    @SuppressWarnings("java:S9428")
    private final MessageDigest md5;

    private final byte[] prefix = new byte[6]; // session id, then version and sequence number after the key
    private final byte[] pad = new byte[BLOCK];

    // MD5 is what RFC 8907 §4.5 defines the pad with, not a choice of hash; TLS (RFC 9887) is the secure transport
    @SuppressWarnings("java:S4790")
    public Obfuscation() {
        try {
            md5 = MessageDigest.getInstance("MD5");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("MD5 is a required JDK algorithm", e);
        }
    }

    /**
     * Hides or reveals, in place, the body of the packet whose header {@code packet} wrapped, with {@code key}; a body
     * of a packet with {@link Tacacs#FLAG_UNENCRYPTED} is left alone.
     */
    public void apply(TacacsPacket packet, MutableDirectBuffer buffer, byte[] key) {
        if (packet.unencrypted()) {
            return;
        }
        apply(
                buffer,
                packet.bodyOffset(),
                packet.bodyLength(),
                packet.sessionId(),
                packet.version(),
                packet.sequenceNumber(),
                key);
    }

    /**
     * Hides or reveals, in place, the body of the whole packet of {@code length} bytes at {@code offset}, by the fields
     * of its own header, whatever its flags say: for a reply just written, or a packet read from a socket, whose header
     * has not been checked. A packet shorter than a header is left alone.
     */
    public void apply(MutableDirectBuffer buffer, int offset, int length, byte[] key) {
        if (length < Tacacs.HEADER_LENGTH) {
            return;
        }
        apply(
                buffer,
                offset + Tacacs.HEADER_LENGTH,
                length - Tacacs.HEADER_LENGTH,
                buffer.getInt(offset + 4, java.nio.ByteOrder.BIG_ENDIAN),
                buffer.getByte(offset) & 0xFF,
                buffer.getByte(offset + 2) & 0xFF,
                key);
    }

    /** As above, from the header's fields: for a packet being written, before its header is read back. */
    public void apply(
            MutableDirectBuffer buffer,
            int bodyOffset,
            int bodyLength,
            int sessionId,
            int version,
            int seqNo,
            byte[] key) {
        prefix[0] = (byte) (sessionId >>> 24);
        prefix[1] = (byte) (sessionId >>> 16);
        prefix[2] = (byte) (sessionId >>> 8);
        prefix[3] = (byte) sessionId;
        prefix[4] = (byte) version;
        prefix[5] = (byte) seqNo;
        for (int done = 0; done < bodyLength; done += BLOCK) {
            md5.update(prefix, 0, 4);
            md5.update(key, 0, key.length);
            md5.update(prefix, 4, 2);
            if (done > 0) {
                md5.update(pad, 0, BLOCK);
            }
            try {
                md5.digest(pad, 0, BLOCK);
            } catch (DigestException e) {
                throw new IllegalStateException(e); // a 16-byte buffer for MD5 cannot be too small
            }
            int n = Math.min(BLOCK, bodyLength - done);
            for (int i = 0; i < n; i++) {
                int at = bodyOffset + done + i;
                buffer.putByte(at, (byte) (buffer.getByte(at) ^ pad[i]));
            }
        }
    }
}

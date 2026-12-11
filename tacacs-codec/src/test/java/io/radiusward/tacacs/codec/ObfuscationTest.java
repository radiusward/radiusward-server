/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tacacs.codec;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/** The pad of RFC 8907 §4.5 against a vector from another implementation and a plain reading of the text. */
class ObfuscationTest {

    private static final byte[] KEY = "tac_plus_key".getBytes(StandardCharsets.US_ASCII);

    @Test
    void theBodyIsHiddenAsAnotherImplementationHidesIt() {
        // Python's hashlib, written from §4.5: session 0x12345678, version 0xC1, sequence 1, body 0..39
        byte[] expected = HexFormat.of()
                .parseHex("da9b54ca788eaf2c5384ccb1f6a26d1f95346d5d5f1edea7eb031e999585904bd2c8242b6c3657cb");
        UnsafeBuffer b = new UnsafeBuffer(new byte[64]);
        for (int i = 0; i < 40; i++) {
            b.putByte(10 + i, (byte) i);
        }
        new Obfuscation().apply(b, 10, 40, 0x12345678, 0xC1, 1, KEY);
        byte[] hidden = new byte[40];
        b.getBytes(10, hidden);
        assertThat(hidden).isEqualTo(expected);
    }

    /** §4.5 read plainly: MD5_1 over session id, key, version, sequence number; MD5_n also over MD5_n-1. */
    private static byte[] reference(byte[] body, int session, int version, int seq, byte[] key) throws Exception {
        byte[] out = body.clone();
        byte[] previous = new byte[0];
        for (int done = 0; done < body.length; done += 16) {
            MessageDigest md5 = MessageDigest.getInstance("MD5");
            md5.update(
                    new byte[] {(byte) (session >>> 24), (byte) (session >>> 16), (byte) (session >>> 8), (byte) session
                    });
            md5.update(key);
            md5.update(new byte[] {(byte) version, (byte) seq});
            md5.update(previous);
            previous = md5.digest();
            for (int i = 0; i < 16 && done + i < body.length; i++) {
                out[done + i] ^= previous[i];
            }
        }
        return out;
    }

    @Test
    void everyLengthMatchesThePlainReadingAndRevealsWhatItHid() throws Exception {
        Obfuscation obfuscation = new Obfuscation();
        for (int length : new int[] {0, 1, 15, 16, 17, 31, 32, 33, 255, 1000}) {
            byte[] body = new byte[length];
            for (int i = 0; i < length; i++) {
                body[i] = (byte) (i * 7 + 3);
            }
            UnsafeBuffer b = new UnsafeBuffer(body.clone());
            obfuscation.apply(b, 0, length, 0xCAFEBABE, 0xC0, 5, KEY);
            byte[] hidden = new byte[length];
            b.getBytes(0, hidden);
            assertThat(hidden).as("%d bytes", length).isEqualTo(reference(body, 0xCAFEBABE, 0xC0, 5, KEY));
            obfuscation.apply(b, 0, length, 0xCAFEBABE, 0xC0, 5, KEY);
            byte[] revealed = new byte[length];
            b.getBytes(0, revealed);
            assertThat(revealed).as("the same operation reveals it").isEqualTo(body);
        }
    }

    @Test
    void aPacketMarkedUnencryptedIsLeftAlone() {
        TacacsEncoder encoder = new TacacsEncoder().header(0, 2, Tacacs.FLAG_UNENCRYPTED, 7);
        UnsafeBuffer b = new UnsafeBuffer(new byte[128]);
        int length =
                encoder.acctReply(b, 0, Tacacs.ACCT_STATUS_SUCCESS, "ok".getBytes(StandardCharsets.US_ASCII), null);
        byte[] before = new byte[length];
        b.getBytes(0, before);
        TacacsPacket p = new TacacsPacket();
        assertThat(p.wrapReply(b, 0, length, 1024)).isEqualTo(TacacsStatus.OK);
        new Obfuscation().apply(p, b, KEY);
        byte[] after = new byte[length];
        b.getBytes(0, after);
        assertThat(after).isEqualTo(before);
    }

    @Test
    void aPacketIsHiddenAndRevealedFromItsHeader() {
        TacacsEncoder encoder = new TacacsEncoder().header(0, 2, 0, 0x0BADF00D);
        UnsafeBuffer b = new UnsafeBuffer(new byte[128]);
        byte[] message = "accounting recorded".getBytes(StandardCharsets.US_ASCII);
        int length = encoder.acctReply(b, 0, Tacacs.ACCT_STATUS_SUCCESS, message, null);
        TacacsPacket p = new TacacsPacket();
        assertThat(p.wrapReply(b, 0, length, 1024)).isEqualTo(TacacsStatus.OK);
        Obfuscation obfuscation = new Obfuscation();
        obfuscation.apply(p, b, KEY);
        AcctReply reply = new AcctReply();
        reply.wrap(b, p.bodyOffset(), p.bodyLength());
        assertThat(reply.serverMessageLength())
                .as("hidden: the lengths are noise")
                .isNotEqualTo(message.length);
        obfuscation.apply(p, b, KEY);
        assertThat(reply.wrap(b, p.bodyOffset(), p.bodyLength())).isEqualTo(TacacsStatus.OK);
        assertThat(reply.serverMessageLength()).isEqualTo(message.length);
    }

    @Test
    void aWholePacketIsHiddenByItsOwnHeaderWhateverItsFlagsSay() throws Exception {
        UnsafeBuffer b = new UnsafeBuffer(new byte[128]);
        int length = new TacacsEncoder()
                .header(1, 3, Tacacs.FLAG_UNENCRYPTED, 0x12345678)
                .acctReply(b, 8, Tacacs.ACCT_STATUS_SUCCESS, "ok".getBytes(StandardCharsets.US_ASCII), null);
        byte[] body = new byte[length - Tacacs.HEADER_LENGTH];
        b.getBytes(8 + Tacacs.HEADER_LENGTH, body);
        Obfuscation obfuscation = new Obfuscation();
        obfuscation.apply(b, 8, length, KEY);
        byte[] hidden = new byte[body.length];
        b.getBytes(8 + Tacacs.HEADER_LENGTH, hidden);
        assertThat(hidden)
                .as("the flag is not consulted: the caller knows the transport")
                .isEqualTo(reference(body, 0x12345678, 0xC1, 3, KEY));
        obfuscation.apply(b, 8, length, KEY);
        byte[] revealed = new byte[body.length];
        b.getBytes(8 + Tacacs.HEADER_LENGTH, revealed);
        assertThat(revealed).isEqualTo(body);
        byte[] header = new byte[Tacacs.HEADER_LENGTH];
        b.getBytes(8, header);
        assertThat(header).as("the header stays in clear").startsWith((byte) 0xC1, (byte) Tacacs.TYPE_ACCOUNTING, (byte)
                3);
        obfuscation.apply(b, 8, Tacacs.HEADER_LENGTH - 1, KEY); // too short for a header: nothing happens
        b.getBytes(8 + Tacacs.HEADER_LENGTH, revealed);
        assertThat(revealed).isEqualTo(body);
    }
}

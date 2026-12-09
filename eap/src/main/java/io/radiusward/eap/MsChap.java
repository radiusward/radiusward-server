/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.eap;

import io.radiusward.auth.Md4;
import io.radiusward.units.Units;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * The calculations of MS-CHAP: version 1 (RFC 2433), version 2 (RFC 2759), its MPPE keys (RFC 3079) and the encryption
 * of key attributes in RADIUS (RFC 2548). Verification only, from the NT password hash.
 */
public final class MsChap {

    private static final byte[] MAGIC_SIGN = ascii("Magic server to client signing constant");
    private static final byte[] MAGIC_PAD = ascii("Pad to make it do more than one iteration");
    private static final byte[] MAGIC_MASTER = ascii("This is the MPPE Master Key");
    private static final byte[] MAGIC_CLIENT_SEND =
            ascii("On the client side, this is the send key; on the server side, it is the receive key.");
    private static final byte[] MAGIC_CLIENT_RECEIVE =
            ascii("On the client side, this is the receive key; on the server side, it is the send key.");
    private static final byte[] PAD_ZEROS = new byte[40];
    private static final byte[] PAD_F2 = filled(40, (byte) 0xF2);

    private MsChap() {}

    /** NtPasswordHash: MD4 of the password in UTF-16LE. */
    public static byte[] ntHash(String password) {
        Scratch t = SCRATCH.get();
        int n = utf16le(password, t);
        byte[] out = new byte[Md4.LENGTH];
        Md4.digest(t.utf16, 0, n, out, 0, t.md4);
        Arrays.fill(t.utf16, 0, n, (byte) 0); // the password does not stay in the buffer
        return out;
    }

    /** The MD4 of {@code ntHash} (the key of MS-CHAPv2's responses and MPPE keys), without working arrays. */
    public static byte[] ntHashHash(byte[] ntHash) {
        byte[] out = new byte[Md4.LENGTH];
        Md4.digest(ntHash, 0, ntHash.length, out, 0, SCRATCH.get().md4);
        return out;
    }

    /**
     * {@code s} in UTF-16LE into {@code t.utf16}, grown when too small; returns the length. As {@code getBytes(UTF_16LE)}:
     * a surrogate without its pair becomes U+FFFD.
     */
    private static int utf16le(String s, Scratch t) {
        int length = s.length();
        if (t.utf16.length < 2 * length) {
            t.utf16 = new byte[Math.max(2 * length, 2 * t.utf16.length)];
        }
        byte[] out = t.utf16;
        int n = 0;
        for (int i = 0; i < length; i++) {
            char ch = s.charAt(i);
            if (Character.isHighSurrogate(ch) && i + 1 < length && Character.isLowSurrogate(s.charAt(i + 1))) {
                out[n++] = (byte) ch;
                out[n++] = (byte) (ch >>> 8);
                ch = s.charAt(++i);
            } else if (Character.isSurrogate(ch)) {
                ch = '\uFFFD';
            }
            out[n++] = (byte) ch;
            out[n++] = (byte) (ch >>> 8);
        }
        return n;
    }

    /** {@code NT-Password} as stored: 32 hex digits, optionally with {@code 0x}; {@code null} if malformed. */
    public static byte[] parseNtPassword(String value) {
        try {
            return Units.hex(value, 16);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** ChallengeResponse: three DES encryptions of the 8-byte challenge with keys from the zero-padded hash. */
    public static byte[] challengeResponse(byte[] challenge, byte[] ntHash) {
        Scratch t = SCRATCH.get();
        byte[] z = t.zeroPadded;
        Arrays.fill(z, (byte) 0);
        System.arraycopy(ntHash, 0, z, 0, Math.min(ntHash.length, z.length));
        byte[] out = new byte[24];
        for (int i = 0; i < 3; i++) {
            des(z, i * 7, challenge, out, i * 8);
        }
        return out;
    }

    /** MS-CHAPv2 ChallengeHash: SHA-1 of peer challenge, authenticator challenge and user name (no domain). */
    public static byte[] challengeHash(byte[] peerChallenge, byte[] authenticatorChallenge, byte[] userName) {
        MessageDigest sha = sha1();
        sha.update(peerChallenge);
        sha.update(authenticatorChallenge);
        sha.update(userName);
        return Arrays.copyOf(sha.digest(), 8);
    }

    /**
     * RFC 2759 GenerateNTResponse: the ChallengeHash of the two challenges and the user name (without a domain), then
     * ChallengeResponse with the NT hash.
     */
    public static byte[] ntResponse(
            byte[] authenticatorChallenge, byte[] peerChallenge, byte[] userName, byte[] ntHash) {
        return challengeResponse(challengeHash(peerChallenge, authenticatorChallenge, v2UserName(userName)), ntHash);
    }

    /** Length of MS-CHAP2-Response (RFC 2548 §2.3.2). */
    public static final int V2_RESPONSE_LENGTH = 50;

    /**
     * The value of MS-CHAP2-Response (RFC 2548 §2.3.2), also inside TTLS: Ident, Flags 0, the 16-byte peer challenge,
     * 8 reserved bytes and the 24-byte NT response.
     */
    public static byte[] v2Response(int ident, byte[] peerChallenge, byte[] ntResponse) {
        byte[] response = new byte[V2_RESPONSE_LENGTH];
        response[0] = (byte) ident;
        System.arraycopy(peerChallenge, 0, response, 2, 16);
        System.arraycopy(ntResponse, 0, response, 26, 24);
        return response;
    }

    /**
     * Whether {@code message}, the server's success message, proves it knew the password: it begins with the expected
     * {@code S=} authenticator response, followed by nothing or by a space and {@code M=} text (RFC 2759 §5).
     */
    public static boolean verifiesAuthenticatorResponse(
            String message, byte[] ntHash, byte[] ntResponse, byte[] challengeHash) {
        String expected = authenticatorResponse(ntHash, ntResponse, challengeHash);
        return message.startsWith(expected)
                && (message.length() == expected.length() || message.charAt(expected.length()) == ' ');
    }

    /** The user name as MS-CHAPv2 hashes it: without a {@code DOMAIN\} prefix. */
    public static byte[] v2UserName(byte[] userName) {
        for (int i = userName.length - 1; i >= 0; i--) {
            if (userName[i] == '\\') {
                return Arrays.copyOfRange(userName, i + 1, userName.length);
            }
        }
        return userName;
    }

    /** MS-CHAPv2 GenerateAuthenticatorResponse: {@code S=} and 40 upper-case hex digits. */
    public static String authenticatorResponse(byte[] ntHash, byte[] ntResponse, byte[] challengeHash) {
        return authenticatorResponseFromKey(ntHashHash(ntHash), ntResponse, challengeHash);
    }

    /** As above, from the hash of the NT hash (the user session key a domain controller returns). */
    public static String authenticatorResponseFromKey(byte[] ntHashHash, byte[] ntResponse, byte[] challengeHash) {
        byte[] ascii = new byte[AUTHENTICATOR_RESPONSE_LENGTH];
        writeAuthenticatorResponse(ntHashHash, ntResponse, challengeHash, ascii, 0);
        return new String(ascii, java.nio.charset.StandardCharsets.US_ASCII);
    }

    /** Length of the authenticator response, {@code S=} and 40 upper-case hex digits. */
    public static final int AUTHENTICATOR_RESPONSE_LENGTH = 42;

    /**
     * {@link #authenticatorResponseFromKey} as ASCII straight into {@code out[at .. at + 42)}: what MS-CHAP2-Success
     * carries, without a String on the way.
     */
    public static void writeAuthenticatorResponse(
            byte[] ntHashHash, byte[] ntResponse, byte[] challengeHash, byte[] out, int at) {
        byte[] digest = SCRATCH.get().sha;
        MessageDigest sha = sha1();
        sha.update(ntHashHash);
        sha.update(ntResponse);
        sha.update(MAGIC_SIGN);
        finish(sha, digest);
        sha.update(digest);
        sha.update(challengeHash);
        sha.update(MAGIC_PAD);
        finish(sha, digest);
        out[at] = 'S';
        out[at + 1] = '=';
        for (int i = 0; i < 20; i++) {
            out[at + 2 + 2 * i] = UPPER_HEX[(digest[i] >> 4) & 0xF];
            out[at + 3 + 2 * i] = UPPER_HEX[digest[i] & 0xF];
        }
    }

    private static final byte[] UPPER_HEX = "0123456789ABCDEF".getBytes(java.nio.charset.StandardCharsets.US_ASCII);

    private static void finish(MessageDigest digest, byte[] into) {
        try {
            digest.digest(into, 0, digest.getDigestLength());
        } catch (java.security.DigestException e) {
            throw new IllegalStateException(e);
        }
    }

    /** RFC 3079 MasterKey of an MS-CHAPv2 exchange. */
    public static byte[] masterKey(byte[] ntHash, byte[] ntResponse) {
        return masterKeyFromKey(ntHashHash(ntHash), ntResponse);
    }

    /** As above, from the hash of the NT hash. */
    public static byte[] masterKeyFromKey(byte[] ntHashHash, byte[] ntResponse) {
        MessageDigest sha = sha1();
        sha.update(ntHashHash);
        sha.update(ntResponse);
        sha.update(MAGIC_MASTER);
        return Arrays.copyOf(sha.digest(), 16);
    }

    /** RFC 3079 GetAsymmetricStartKey for the server (the NAS): its send or its receive key, 128 bits. */
    public static byte[] serverKey(byte[] masterKey, boolean send) {
        MessageDigest sha = sha1();
        sha.update(masterKey);
        sha.update(PAD_ZEROS);
        sha.update(send ? MAGIC_CLIENT_RECEIVE : MAGIC_CLIENT_SEND);
        sha.update(PAD_F2);
        return Arrays.copyOf(sha.digest(), 16);
    }

    /**
     * RFC 2548 §2.4.2 (MS-MPPE-Send-Key, MS-MPPE-Recv-Key): salt, then the key's length, the key and zero padding to
     * a multiple of 16, each block XORed with MD5(secret, previous block or request authenticator and salt).
     *
     * @param salt two bytes, the first with its high bit set, unique within the packet
     */
    public static byte[] encryptKey(byte[] key, byte[] secret, byte[] requestAuthenticator, byte[] salt) {
        byte[] plain = new byte[((key.length + 1 + 15) / 16) * 16];
        plain[0] = (byte) key.length;
        System.arraycopy(key, 0, plain, 1, key.length);
        byte[] out = new byte[2 + plain.length];
        out[0] = salt[0];
        out[1] = salt[1];
        hide(plain, secret, requestAuthenticator, salt, out, 2);
        return out;
    }

    /**
     * {@link #encryptKey} in reverse, as the receiving side does it: the key, of the length its first byte gives;
     * {@code null} if {@code value} is not a salt and whole blocks or that length does not fit.
     */
    public static byte[] decryptKey(byte[] value, byte[] secret, byte[] requestAuthenticator) {
        if (value.length < 2 + 16 || (value.length - 2) % 16 != 0) {
            return null;
        }
        MessageDigest md5 = md5();
        byte[] plain = new byte[value.length - 2];
        for (int block = 0; block < plain.length; block += 16) {
            md5.update(secret);
            if (block == 0) {
                md5.update(requestAuthenticator);
                md5.update(value, 0, 2); // the salt
            } else {
                md5.update(value, block - 16 + 2, 16); // the previous cipher block
            }
            byte[] b = md5.digest();
            for (int i = 0; i < 16; i++) {
                plain[block + i] = (byte) (value[2 + block + i] ^ b[i]);
            }
        }
        int length = plain[0] & 0xFF;
        return length > plain.length - 1 ? null : java.util.Arrays.copyOfRange(plain, 1, 1 + length);
    }

    /**
     * RFC 2548 §2.4.1 (MS-CHAP-MPPE-Keys of MS-CHAPv1): the 8-byte LAN Manager key, the 16-byte NT key and 8 zero
     * bytes, hidden like User-Password (RFC 2865 §5.2) with the request authenticator.
     */
    public static byte[] encryptV1Keys(byte[] lmKey, byte[] ntKey, byte[] secret, byte[] requestAuthenticator) {
        byte[] plain = new byte[32];
        System.arraycopy(lmKey, 0, plain, 0, 8);
        System.arraycopy(ntKey, 0, plain, 8, 16);
        byte[] out = new byte[32];
        hide(plain, secret, requestAuthenticator, new byte[0], out, 0);
        return out;
    }

    private static void hide(byte[] plain, byte[] secret, byte[] authenticator, byte[] salt, byte[] out, int at) {
        MessageDigest md5 = md5();
        byte[] b = SCRATCH.get().md5;
        for (int block = 0; block < plain.length; block += 16) {
            md5.update(secret);
            if (block == 0) {
                md5.update(authenticator);
                md5.update(salt);
            } else {
                md5.update(out, at + block - 16, 16); // the previous cipher block, already in out
            }
            finish(md5, b);
            for (int i = 0; i < 16; i++) {
                out[at + block + i] = (byte) (plain[block + i] ^ b[i]);
            }
        }
    }

    /** DES with a 56-bit key (7 bytes spread over 8, parity bits left to the cipher). */
    public static byte[] des(byte[] key7, byte[] block) {
        byte[] out = new byte[8];
        des(key7, 0, block, out, 0);
        return out;
    }

    /** DES of the 8-byte {@code block} with the 7-byte key at {@code key7[keyAt]}, into {@code out[outAt .. +8)}. */
    private static void des(byte[] key7, int keyAt, byte[] block, byte[] out, int outAt) {
        byte[] key = SCRATCH.get().desKey; // SecretKeySpec copies it
        int k = keyAt;
        key[0] = (byte) (key7[k] & 0xFE);
        key[1] = (byte) ((key7[k] << 7 | (key7[k + 1] & 0xFF) >>> 1) & 0xFE);
        key[2] = (byte) ((key7[k + 1] << 6 | (key7[k + 2] & 0xFF) >>> 2) & 0xFE);
        key[3] = (byte) ((key7[k + 2] << 5 | (key7[k + 3] & 0xFF) >>> 3) & 0xFE);
        key[4] = (byte) ((key7[k + 3] << 4 | (key7[k + 4] & 0xFF) >>> 4) & 0xFE);
        key[5] = (byte) ((key7[k + 4] << 3 | (key7[k + 5] & 0xFF) >>> 5) & 0xFE);
        key[6] = (byte) ((key7[k + 5] << 2 | (key7[k + 6] & 0xFF) >>> 6) & 0xFE);
        key[7] = (byte) (key7[k + 6] << 1 & 0xFE);
        try {
            Cipher cipher = DES.get();
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "DES"));
            cipher.doFinal(block, 0, 8, out, outAt);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("DES is part of every JDK", e);
        }
    }

    /** Small buffers a thread reuses: no array per DES block, digest or response. */
    private static final class Scratch {
        final byte[] desKey = new byte[8];
        final byte[] zeroPadded = new byte[21];
        final byte[] sha = new byte[20];
        final byte[] md5 = new byte[16];
        final int[] md4 = new int[16];
        /** A password in UTF-16LE, wiped after use; grows for a longer one. */
        byte[] utf16 = new byte[128];
    }

    @SuppressWarnings("java:S5164") // lives as long as the RADIUS server's fixed workers; holds no data between calls
    private static final ThreadLocal<Scratch> SCRATCH = ThreadLocal.withInitial(Scratch::new);

    // One instance of each per thread: getInstance parses the transformation and searches the providers on every
    // call, which made up most of an MS-CHAPv2 decision's CPU (three DES blocks, several digests per request).
    // Each method below takes its instance, uses it to the end and calls nothing that takes the same one.
    // They live as long as their thread (the RADIUS server's fixed workers), hold no request's or user's data between
    // calls, and are a few hundred bytes each: nothing to remove (S5164). DES in ECB mode, MD5 and SHA-1 are what
    // MS-CHAP is defined with (RFC 2433, RFC 2759, RFC 3079, RFC 2548), not a choice (S5542, S5547, S4790).
    @SuppressWarnings({"java:S5164", "java:S5542", "java:S5547"})
    private static final ThreadLocal<Cipher> DES =
            ThreadLocal.withInitial(() -> instance(() -> Cipher.getInstance("DES/ECB/NoPadding")));

    @SuppressWarnings({"java:S5164", "java:S4790"})
    private static final ThreadLocal<MessageDigest> SHA1 =
            ThreadLocal.withInitial(() -> instance(() -> MessageDigest.getInstance("SHA-1")));

    @SuppressWarnings({"java:S5164", "java:S4790"})
    private static final ThreadLocal<MessageDigest> MD5 =
            ThreadLocal.withInitial(() -> instance(() -> MessageDigest.getInstance("MD5")));

    private interface Factory<T> {
        T create() throws GeneralSecurityException;
    }

    private static <T> T instance(Factory<T> factory) {
        try {
            return factory.create();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("part of every JDK", e);
        }
    }

    private static MessageDigest sha1() {
        MessageDigest sha = SHA1.get();
        sha.reset(); // left half-way by an exception in an earlier call
        return sha;
    }

    private static MessageDigest md5() {
        MessageDigest md5 = MD5.get();
        md5.reset();
        return md5;
    }

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] filled(int n, byte value) {
        byte[] b = new byte[n];
        Arrays.fill(b, value);
        return b;
    }
}

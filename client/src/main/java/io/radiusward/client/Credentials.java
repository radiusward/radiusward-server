/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.client;

import io.radiusward.eap.MsChap;
import io.radiusward.radius.codec.AccessRequests;
import io.radiusward.radius.codec.RadiusPacketEncoder;
import io.radiusward.radius.codec.attributes.Microsoft;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.Random;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * The credential attributes of an Access-Request, as a NAS writes them: PAP (RFC 2865 §5.2), CHAP (RFC 1994, RFC 2865
 * §5.3) and MS-CHAPv2 (RFC 2759, RFC 2548 §2.3). The MD4 and DES of MS-CHAP are fixed by the protocol. Used by
 * {@link PacketBuilder} and by radclient, which writes them into its own encoder.
 */
public final class Credentials {

    /** The ways an Access-Request can carry a password. */
    public enum Method {
        PAP,
        CHAP,
        MSCHAPV2;

        /** {@code pap}, {@code chap} or {@code mschapv2} (also {@code mschap2}, {@code ms-chapv2}), in any case. */
        public static Method parse(String name) {
            return switch (name.trim().toLowerCase(Locale.ROOT)) {
                case "pap" -> PAP;
                case "chap" -> CHAP;
                case "mschapv2", "mschap2", "ms-chapv2" -> MSCHAPV2;
                default -> throw new IllegalArgumentException("unknown method " + name + " (pap|chap|mschapv2)");
            };
        }
    }

    private final Random random;
    private final AccessRequests requests = new AccessRequests();
    private final UnsafeBuffer encrypted = new UnsafeBuffer(new byte[AccessRequests.MAX_PASSWORD]);

    /** @param random the source of challenges; a {@link java.security.SecureRandom} outside tests and load */
    public Credentials(Random random) {
        this.random = random;
    }

    /** Writes User-Password, CHAP-Password and CHAP-Challenge, or MS-CHAP-Challenge and MS-CHAP2-Response. */
    public void write(
            RadiusPacketEncoder encoder,
            byte[] requestAuthenticator,
            String user,
            String password,
            Method method,
            byte[] secret) {
        byte[] pw = password.getBytes(StandardCharsets.UTF_8);
        switch (method) {
            case PAP -> {
                int length = requests.encryptUserPassword(
                        new UnsafeBuffer(pw),
                        0,
                        pw.length,
                        new UnsafeBuffer(requestAuthenticator),
                        0,
                        secret,
                        encrypted,
                        0);
                if (length < 0) {
                    throw new IllegalArgumentException(
                            "a PAP password is at most " + AccessRequests.MAX_PASSWORD + " bytes");
                }
                encoder.attribute(AccessRequests.USER_PASSWORD, encrypted, 0, length);
            }
            case CHAP -> {
                byte[] challenge = bytes(16);
                int identifier = random.nextInt(256);
                encoder.attribute(AccessRequests.CHAP_PASSWORD, chapPassword(identifier, pw, challenge));
                encoder.attribute(AccessRequests.CHAP_CHALLENGE, challenge);
            }
            case MSCHAPV2 -> {
                byte[] authenticatorChallenge = bytes(16);
                byte[] peerChallenge = bytes(16);
                byte[] response = MsChap.v2Response(
                        random.nextInt(256),
                        peerChallenge,
                        ntResponse(authenticatorChallenge, peerChallenge, user, password));
                encoder.vendorAttribute(Microsoft.VENDOR_ID, Microsoft.CHAP_CHALLENGE, authenticatorChallenge);
                encoder.vendorAttribute(Microsoft.VENDOR_ID, Microsoft.CHAP2_RESPONSE, response);
            }
        }
    }

    private byte[] bytes(int n) {
        byte[] b = new byte[n];
        random.nextBytes(b);
        return b;
    }

    /** CHAP Identifier, then {@code MD5(Identifier + password + challenge)}. */
    public static byte[] chapPassword(int identifier, byte[] password, byte[] challenge) {
        MessageDigest md5 = digest("MD5");
        md5.update((byte) identifier);
        md5.update(password);
        md5.update(challenge);
        byte[] out = new byte[17];
        out[0] = (byte) identifier;
        System.arraycopy(md5.digest(), 0, out, 1, 16);
        return out;
    }

    /**
     * RFC 2759 GenerateNTResponse: ChallengeHash (the user name without a {@code DOMAIN\\} prefix), then
     * ChallengeResponse with the NT password hash ({@link MsChap#ntResponse}).
     */
    public static byte[] ntResponse(byte[] authenticatorChallenge, byte[] peerChallenge, String user, String password) {
        return MsChap.ntResponse(
                authenticatorChallenge, peerChallenge, user.getBytes(StandardCharsets.UTF_8), MsChap.ntHash(password));
    }

    private static MessageDigest digest(String algorithm) {
        try {
            return MessageDigest.getInstance(algorithm);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(algorithm + " is part of every JDK", e);
        }
    }
}

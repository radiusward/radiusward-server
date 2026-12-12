/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static io.radiusward.radius.codec.attributes.Ietf.CALLING_STATION_ID;
import static io.radiusward.radius.codec.attributes.Ietf.CHAP_CHALLENGE;
import static io.radiusward.radius.codec.attributes.Ietf.CHAP_PASSWORD;
import static io.radiusward.radius.codec.attributes.Ietf.NAS_PORT_ID;
import static io.radiusward.radius.codec.attributes.Ietf.SERVICE_TYPE;
import static io.radiusward.radius.codec.attributes.Ietf.STATE;
import static io.radiusward.radius.codec.attributes.Ietf.USER_NAME;
import static io.radiusward.radius.codec.attributes.Ietf.USER_PASSWORD;

import io.radiusward.radius.codec.AccessRequests;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacketEncoder;
import io.radiusward.radius.codec.attributes.Microsoft;
import io.radiusward.tacacs.codec.Tacacs;
import java.nio.charset.StandardCharsets;
import org.agrona.DirectBuffer;
import org.agrona.MutableDirectBuffer;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * A TACACS+ login as the Access-Request the workers decide (ADR 0070): User-Name with User-Password (PAP and the
 * ASCII login), CHAP-Password and CHAP-Challenge (CHAP), or Microsoft's MS-CHAP attributes (MS-CHAPv1 and v2, from
 * RFC 8907 §5.4.2's data: the PPP id, the challenge and the 49-byte response); NAS-Port-Id and Calling-Station-Id
 * from the START's port and remote address; Service-Type Login-User, or Administrative-User for {@code enable};
 * Message-Authenticator, signed with the device's RADIUS secret like any NAS's request. Never on the wire: the auth
 * agent takes it from the {@link TacacsLink}. Allocates nothing per login; one per agent thread.
 */
final class TacacsAccessRequests {

    /** RFC 2865 §5.6 Service-Type. */
    static final int LOGIN_USER = 1;

    static final int ADMINISTRATIVE_USER = 6;

    /** The longest value of a RADIUS attribute. */
    private static final int MAX_VALUE = 253;

    private static final int CHAP_RESPONSE = 16;
    private static final int MS_CHAP_RESPONSE = 49;

    /** Why a login could not be put into an Access-Request: answered with FAIL. */
    static final int TOO_LONG = -1;

    static final int BAD_DATA = -2;

    private final RadiusPacketEncoder encoder = new RadiusPacketEncoder();
    private final RadiusAuthenticator authenticator = new RadiusAuthenticator();
    private final AccessRequests credentials = new AccessRequests();
    private final UnsafeBuffer requestAuthenticator = new UnsafeBuffer(new byte[16]);
    private final UnsafeBuffer scratch = new UnsafeBuffer(new byte[AccessRequests.MAX_PASSWORD + 64]);
    private final long seed;
    private long counter;

    /** The user names of {@code enable} per privilege level: {@code $enab0$} to {@code $enab15$}. */
    private final byte[][] enableUsers = new byte[16][];

    /** @param seed different on every RADIUS server and start, so request authenticators never repeat */
    TacacsAccessRequests(long seed) {
        this.seed = seed;
        for (int level = 0; level < enableUsers.length; level++) {
            enableUsers[level] = ("$enab" + level + "$").getBytes(StandardCharsets.US_ASCII);
        }
    }

    /**
     * The user name whose credential an {@code enable} to {@code level} is checked against, {@code $enab15$} for
     * level 15 (the convention of TACACS+ servers); {@code null} for a level above 15.
     */
    byte[] enableUser(int level) {
        return level >= 0 && level < enableUsers.length ? enableUsers[level] : null;
    }

    /**
     * Writes the Access-Request of one login into {@code out}.
     *
     * @param user the user name, or the {@code enable} user
     * @param type the TACACS+ authentication type: PAP or ASCII (a password), CHAP, MS-CHAP, MS-CHAPv2
     * @param data a PAP or ASCII password, or the CHAP or MS-CHAP data of the START; the one-time code that answers
     *     an Access-Challenge
     * @param state the State of the Access-Challenge the request answers (RFC 2865 §5.24); {@code stateLength} 0 for
     *     none
     * @return the request's length, or {@link #TOO_LONG} or {@link #BAD_DATA}
     */
    int write(
            MutableDirectBuffer out,
            int identifier,
            byte[] secret,
            boolean enable,
            byte[] user,
            int userLength,
            int type,
            DirectBuffer data,
            int dataOffset,
            int dataLength,
            byte[] port,
            int portLength,
            byte[] remote,
            int remoteLength,
            byte[] state,
            int stateLength) {
        if (userLength == 0 || userLength > MAX_VALUE) {
            return TOO_LONG;
        }
        requestAuthenticator.putLong(0, seed);
        requestAuthenticator.putLong(8, ++counter);
        encoder.wrap(out, 0).header(RadiusCode.ACCESS_REQUEST, identifier).authenticator(requestAuthenticator, 0);
        int messageAuthenticator = encoder.messageAuthenticator();
        scratch.putBytes(0, user, 0, userLength);
        encoder.attribute(USER_NAME, scratch, 0, userLength);
        int status = switch (type) {
            case Tacacs.AUTHEN_TYPE_CHAP -> chap(data, dataOffset, dataLength);
            case Tacacs.AUTHEN_TYPE_MSCHAP -> msChap(data, dataOffset, dataLength, false);
            case Tacacs.AUTHEN_TYPE_MSCHAPV2 -> msChap(data, dataOffset, dataLength, true);
            default -> password(data, dataOffset, dataLength, secret);
        };
        if (status < 0) {
            return status;
        }
        if (portLength > 0 && portLength <= MAX_VALUE) {
            scratch.putBytes(0, port, 0, portLength);
            encoder.attribute(NAS_PORT_ID, scratch, 0, portLength);
        }
        if (remoteLength > 0 && remoteLength <= MAX_VALUE) {
            scratch.putBytes(0, remote, 0, remoteLength);
            encoder.attribute(CALLING_STATION_ID, scratch, 0, remoteLength);
        }
        encoder.uint32(SERVICE_TYPE, enable ? ADMINISTRATIVE_USER : LOGIN_USER);
        if (stateLength > 0 && stateLength <= MAX_VALUE) {
            scratch.putBytes(0, state, 0, stateLength);
            encoder.attribute(STATE, scratch, 0, stateLength);
        }
        int length = encoder.finish();
        authenticator.signAccessRequest(out, 0, length, messageAuthenticator, secret);
        return length;
    }

    /** User-Password: PAP's data, or the password typed in an ASCII login (RFC 2865 §5.2, at most 128 bytes). */
    private int password(DirectBuffer password, int offset, int length, byte[] secret) {
        if (length > AccessRequests.MAX_PASSWORD) {
            return TOO_LONG;
        }
        int encrypted =
                credentials.encryptUserPassword(password, offset, length, requestAuthenticator, 0, secret, scratch, 0);
        encoder.attribute(USER_PASSWORD, scratch, 0, encrypted);
        scratch.setMemory(0, encrypted, (byte) 0);
        return 0;
    }

    /** CHAP (RFC 8907 §5.4.2.3): the PPP id, the challenge, the 16-byte response. */
    private int chap(DirectBuffer data, int offset, int length) {
        int challenge = length - 1 - CHAP_RESPONSE;
        if (challenge < 1 || challenge > MAX_VALUE) {
            return BAD_DATA;
        }
        scratch.putByte(0, data.getByte(offset)); // CHAP-Password: the id, then the response
        scratch.putBytes(1, data, offset + 1 + challenge, CHAP_RESPONSE);
        encoder.attribute(CHAP_PASSWORD, scratch, 0, 1 + CHAP_RESPONSE);
        encoder.attribute(CHAP_CHALLENGE, data, offset + 1, challenge);
        return 0;
    }

    /**
     * MS-CHAP (RFC 8907 §5.4.2.4, §5.4.2.5): the PPP id, the challenge, and the 49-byte response as RFC 2433 and RFC
     * 2759 put it in a PPP packet: LM and NT response, or peer challenge, reserved and NT response, then the flags.
     * RFC 2548's attributes start with the id and the flags instead.
     */
    private int msChap(DirectBuffer data, int offset, int length, boolean v2) {
        int challenge = length - 1 - MS_CHAP_RESPONSE;
        if (challenge < 1 || challenge > MAX_VALUE) {
            return BAD_DATA;
        }
        int response = offset + 1 + challenge;
        scratch.putByte(0, data.getByte(offset)); // Ident
        scratch.putByte(1, data.getByte(response + MS_CHAP_RESPONSE - 1)); // Flags
        scratch.putBytes(2, data, response, MS_CHAP_RESPONSE - 1);
        encoder.vendorAttribute(Microsoft.VENDOR_ID, Microsoft.CHAP_CHALLENGE, data, offset + 1, challenge);
        encoder.vendorAttribute(
                Microsoft.VENDOR_ID,
                v2 ? Microsoft.CHAP2_RESPONSE : Microsoft.CHAP_RESPONSE,
                scratch,
                0,
                1 + MS_CHAP_RESPONSE);
        return 0;
    }
}

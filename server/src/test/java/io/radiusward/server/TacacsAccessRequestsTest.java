/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.radius.codec.AccessRequests;
import io.radiusward.radius.codec.DecodeStatus;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.codec.attributes.Ietf;
import io.radiusward.radius.codec.attributes.Microsoft;
import io.radiusward.tacacs.codec.Tacacs;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/**
 * A TACACS+ login as the Access-Request the workers decide (ADR 0070): each method's attributes, as a NAS would send
 * them, signed with the device's secret; logins that cannot be put into one.
 */
class TacacsAccessRequestsTest {

    private static final byte[] SECRET = "device-secret".getBytes(StandardCharsets.US_ASCII);

    private final TacacsAccessRequests requests = new TacacsAccessRequests(42);
    private final UnsafeBuffer out = new UnsafeBuffer(new byte[RadiusPacket.MAX_LENGTH]);
    private final RadiusPacket packet = new RadiusPacket();

    private static byte[] b(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    private int write(boolean enable, String user, int type, byte[] data) {
        byte[] u = b(user);
        return requests.write(
                out,
                7,
                SECRET,
                enable,
                u,
                u.length,
                type,
                new UnsafeBuffer(data),
                0,
                data.length,
                b("tty1"),
                4,
                b("192.0.2.9"),
                9,
                null,
                0);
    }

    private void wrap(int length) {
        assertThat(length).isPositive();
        assertThat(packet.wrap(out, 0, length)).isEqualTo(DecodeStatus.OK);
        assertThat(packet.code()).isEqualTo(RadiusCode.ACCESS_REQUEST);
        assertThat(packet.identifier()).isEqualTo(7);
        assertThat(new RadiusAuthenticator().verifyRequestMessageAuthenticator(packet, SECRET))
                .as("signed with the device's secret")
                .isTrue();
    }

    private byte[] value(int type) {
        int at = packet.findAttribute(type);
        assertThat(at).as("attribute %d", type).isNotNegative();
        byte[] v = new byte[packet.valueLength(at)];
        out.getBytes(packet.valueOffset(at), v);
        return v;
    }

    /** The value of a Microsoft vendor attribute, walking the attributes after the header. */
    private byte[] microsoft(int vendorType) {
        for (int p = RadiusPacket.HEADER_LENGTH; p < packet.length(); p += out.getByte(p + 1) & 0xFF) {
            if ((out.getByte(p) & 0xFF) == 26
                    && out.getInt(p + 2, java.nio.ByteOrder.BIG_ENDIAN) == Microsoft.VENDOR_ID
                    && (out.getByte(p + 6) & 0xFF) == vendorType) {
                byte[] v = new byte[(out.getByte(p + 7) & 0xFF) - 2];
                out.getBytes(p + 8, v);
                return v;
            }
        }
        throw new AssertionError("no Microsoft attribute " + vendorType);
    }

    @Test
    void papCarriesTheUserPasswordTheWorkersDecrypt() {
        wrap(write(false, "alice", Tacacs.AUTHEN_TYPE_PAP, b("arctangent")));
        assertThat(packet.string(Ietf.USER_NAME)).isEqualTo("alice");
        assertThat(packet.string(Ietf.NAS_PORT_ID)).isEqualTo("tty1");
        assertThat(packet.string(Ietf.CALLING_STATION_ID)).isEqualTo("192.0.2.9");
        assertThat(value(Ietf.SERVICE_TYPE)).containsExactly(0, 0, 0, TacacsAccessRequests.LOGIN_USER);
        UnsafeBuffer password = new UnsafeBuffer(new byte[AccessRequests.MAX_PASSWORD]);
        int length = new AccessRequests().decryptUserPassword(packet, SECRET, password, 0);
        assertThat(password.getStringWithoutLengthAscii(0, length)).isEqualTo("arctangent");
        assertThat(new AccessRequests().method(packet)).isEqualTo(AccessRequests.METHOD_PAP);
    }

    @Test
    void chapCarriesTheIdAndResponseAndTheChallenge() throws Exception {
        byte[] challenge = b("0123456789abcdef");
        java.security.MessageDigest md5 = java.security.MessageDigest.getInstance("MD5");
        md5.update((byte) 9);
        md5.update(b("arctangent"));
        md5.update(challenge);
        byte[] response = md5.digest();
        byte[] data = new byte[1 + challenge.length + 16];
        data[0] = 9;
        System.arraycopy(challenge, 0, data, 1, challenge.length);
        System.arraycopy(response, 0, data, 1 + challenge.length, 16);
        wrap(write(false, "alice", Tacacs.AUTHEN_TYPE_CHAP, data));
        assertThat(value(Ietf.CHAP_CHALLENGE)).isEqualTo(challenge);
        UnsafeBuffer password = new UnsafeBuffer(b("arctangent"));
        assertThat(new AccessRequests().verifyChap(packet, password, 0, 10)).isEqualTo(AccessRequests.CHAP_MATCH);
    }

    @Test
    void msChapResponsesAreRearrangedAsRfc2548Has() {
        byte[] challenge = new byte[8];
        Arrays.fill(challenge, (byte) 0x11);
        byte[] response = new byte[49]; // LM (24), NT (24), flags
        for (int i = 0; i < 49; i++) {
            response[i] = (byte) (i + 1);
        }
        byte[] data = concat(new byte[] {5}, challenge, response);
        wrap(write(false, "alice", Tacacs.AUTHEN_TYPE_MSCHAP, data));
        assertThat(microsoft(Microsoft.CHAP_CHALLENGE)).isEqualTo(challenge);
        byte[] attribute = microsoft(Microsoft.CHAP_RESPONSE);
        assertThat(attribute).hasSize(50);
        assertThat(attribute[0]).as("ident").isEqualTo((byte) 5);
        assertThat(attribute[1]).as("flags, last in the PPP response").isEqualTo((byte) 49);
        assertThat(Arrays.copyOfRange(attribute, 2, 50)).isEqualTo(Arrays.copyOf(response, 48));
        assertThat(new AccessRequests().method(packet)).isEqualTo(AccessRequests.METHOD_MS_CHAP);

        byte[] v2challenge = new byte[16];
        wrap(write(false, "alice", Tacacs.AUTHEN_TYPE_MSCHAPV2, concat(new byte[] {6}, v2challenge, response)));
        assertThat(microsoft(Microsoft.CHAP_CHALLENGE)).hasSize(16);
        byte[] v2 = microsoft(Microsoft.CHAP2_RESPONSE);
        assertThat(v2[0]).isEqualTo((byte) 6);
        assertThat(v2[1]).isEqualTo((byte) 49);
        assertThat(Arrays.copyOfRange(v2, 2, 18)).as("peer challenge").isEqualTo(Arrays.copyOf(response, 16));
        assertThat(new AccessRequests().method(packet)).isEqualTo(AccessRequests.METHOD_MS_CHAP2);
    }

    @Test
    void enableIsAnAdministrativeLoginOfTheLevelsUser() {
        assertThat(new String(requests.enableUser(15), StandardCharsets.US_ASCII))
                .isEqualTo("$enab15$");
        assertThat(new String(requests.enableUser(0), StandardCharsets.US_ASCII))
                .isEqualTo("$enab0$");
        assertThat(requests.enableUser(16)).isNull();
        assertThat(requests.enableUser(-1)).isNull();
        wrap(write(true, "$enab15$", Tacacs.AUTHEN_TYPE_ASCII, b("enable-secret")));
        assertThat(packet.string(Ietf.USER_NAME)).isEqualTo("$enab15$");
        assertThat(value(Ietf.SERVICE_TYPE)).containsExactly(0, 0, 0, TacacsAccessRequests.ADMINISTRATIVE_USER);
    }

    @Test
    void loginsThatDoNotFitAreRefused() {
        assertThat(write(false, "", Tacacs.AUTHEN_TYPE_PAP, b("x"))).isEqualTo(TacacsAccessRequests.TOO_LONG);
        assertThat(write(false, "u".repeat(254), Tacacs.AUTHEN_TYPE_PAP, b("x")))
                .isEqualTo(TacacsAccessRequests.TOO_LONG);
        assertThat(write(false, "alice", Tacacs.AUTHEN_TYPE_PAP, new byte[129]))
                .isEqualTo(TacacsAccessRequests.TOO_LONG);
        assertThat(write(false, "alice", Tacacs.AUTHEN_TYPE_CHAP, new byte[17]))
                .as("no challenge")
                .isEqualTo(TacacsAccessRequests.BAD_DATA);
        assertThat(write(false, "alice", Tacacs.AUTHEN_TYPE_MSCHAP, new byte[50]))
                .isEqualTo(TacacsAccessRequests.BAD_DATA);
        assertThat(write(false, "alice", Tacacs.AUTHEN_TYPE_MSCHAPV2, new byte[400]))
                .as("a challenge longer than an attribute holds")
                .isEqualTo(TacacsAccessRequests.BAD_DATA);
    }

    @Test
    void longPortsAndAddressesAreLeftOut() {
        byte[] u = b("alice");
        byte[] data = b("pw");
        byte[] longField = new byte[255];
        int length = requests.write(
                out,
                1,
                SECRET,
                false,
                u,
                u.length,
                Tacacs.AUTHEN_TYPE_PAP,
                new UnsafeBuffer(data),
                0,
                2,
                longField,
                255,
                longField,
                255,
                null,
                0);
        wrap2(length);
        assertThat(packet.findAttribute(Ietf.NAS_PORT_ID)).isNegative();
        assertThat(packet.findAttribute(Ietf.CALLING_STATION_ID)).isNegative();
    }

    @Test
    void theCodeThatAnswersAChallengeCarriesItsState() {
        byte[] u = b("alice");
        byte[] code = b("123456");
        byte[] state = new byte[16];
        java.util.Arrays.fill(state, (byte) 0x5A);
        int length = requests.write(
                out,
                3,
                SECRET,
                false,
                u,
                u.length,
                Tacacs.AUTHEN_TYPE_ASCII,
                new UnsafeBuffer(code),
                0,
                code.length,
                null,
                0,
                null,
                0,
                state,
                state.length);
        wrap2(length);
        int at = packet.findAttribute(Ietf.STATE);
        assertThat(at).as("State of the challenge").isNotNegative();
        byte[] sent = new byte[packet.valueLength(at)];
        packet.buffer().getBytes(packet.valueOffset(at), sent);
        assertThat(sent).isEqualTo(state);
        assertThat(packet.findAttribute(Ietf.USER_PASSWORD))
                .as("the code as the password")
                .isNotNegative();

        wrap2(write(false, "alice", Tacacs.AUTHEN_TYPE_PAP, b("pw")));
        assertThat(packet.findAttribute(Ietf.STATE))
                .as("no State without a challenge")
                .isNegative();
    }

    private void wrap2(int length) {
        assertThat(packet.wrap(out, 0, length)).isEqualTo(DecodeStatus.OK);
    }

    @Test
    void everyRequestHasItsOwnAuthenticator() {
        write(false, "alice", Tacacs.AUTHEN_TYPE_PAP, b("pw"));
        byte[] first = new byte[16];
        out.getBytes(4, first);
        write(false, "alice", Tacacs.AUTHEN_TYPE_PAP, b("pw"));
        byte[] second = new byte[16];
        out.getBytes(4, second);
        assertThat(second).isNotEqualTo(first);
        byte[] other = new byte[16];
        new TacacsAccessRequests(43)
                .write(
                        out,
                        7,
                        SECRET,
                        false,
                        b("a"),
                        1,
                        Tacacs.AUTHEN_TYPE_PAP,
                        new UnsafeBuffer(b("p")),
                        0,
                        1,
                        null,
                        0,
                        null,
                        0,
                        null,
                        0);
        out.getBytes(4, other);
        assertThat(other).as("another seed").isNotEqualTo(first);
    }

    private static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += p.length;
        }
        byte[] all = new byte[n];
        int at = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, all, at, p.length);
            at += p.length;
        }
        return all;
    }
}

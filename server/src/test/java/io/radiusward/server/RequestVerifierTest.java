/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static io.radiusward.server.RequestVerifier.AUTHENTICATOR_FAILED;
import static io.radiusward.server.RequestVerifier.MESSAGE_AUTHENTICATOR_FAILED;
import static io.radiusward.server.RequestVerifier.MESSAGE_AUTHENTICATOR_MISSING;
import static io.radiusward.server.RequestVerifier.OK;
import static io.radiusward.server.RequestVerifier.RESPOND_WITH_MESSAGE_AUTHENTICATOR;
import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.client.PacketBuilder;
import io.radiusward.radius.codec.DecodeStatus;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.server.NasClient.MessageAuthenticatorPolicy;
import java.nio.charset.StandardCharsets;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/** Every Message-Authenticator rule of both agents, with packets alone: no socket, no agent. */
class RequestVerifierTest {

    private static final byte[] SECRET = "testing123".getBytes(StandardCharsets.US_ASCII);
    private static final int EAP_MESSAGE = 79;

    private final RequestVerifier verifier = new RequestVerifier(new RadiusAuthenticator());

    private static NasClient nas(MessageAuthenticatorPolicy accounting, MessageAuthenticatorPolicy access) {
        return NasClient.builder("nas", 1)
                .network(0x7F000001, 32)
                .secret(SECRET)
                .messageAuthenticator(accounting)
                .accessMessageAuthenticator(access)
                .build();
    }

    private static RadiusPacket packet(byte[] bytes) {
        RadiusPacket p = new RadiusPacket();
        assertThat(p.wrap(new UnsafeBuffer(bytes), 0, bytes.length)).isEqualTo(DecodeStatus.OK);
        return p;
    }

    private static RadiusPacket accounting(boolean withMa) {
        PacketBuilder b = PacketBuilder.accountingRequest(1).secret(SECRET).uint32(40, 1);
        return packet((withMa ? b.messageAuthenticator() : b).build());
    }

    private static RadiusPacket access(boolean withMa, boolean eap) {
        PacketBuilder b = PacketBuilder.accessRequest(2).secret(SECRET).attribute(1, "alice");
        if (eap) {
            b.attribute(EAP_MESSAGE, new byte[] {2, 1, 0, 5, 1});
        }
        return packet((withMa ? b.messageAuthenticator() : b).build());
    }

    /** The same packet with a byte of its Message-Authenticator changed. */
    private static RadiusPacket forged(RadiusPacket p) {
        byte[] bytes = new byte[p.length()];
        p.buffer().getBytes(0, bytes);
        bytes[bytes.length - 1] ^= 1; // the Message-Authenticator is the last attribute
        return packet(bytes);
    }

    @Test
    void accountingFollowsTheEntrysPolicy() {
        NasClient off = nas(MessageAuthenticatorPolicy.OFF, MessageAuthenticatorPolicy.OFF);
        NasClient optional = nas(MessageAuthenticatorPolicy.OPTIONAL, MessageAuthenticatorPolicy.OFF);
        NasClient required = nas(MessageAuthenticatorPolicy.REQUIRED, MessageAuthenticatorPolicy.OFF);

        assertThat(verifier.accounting(accounting(false), off)).isEqualTo(OK);
        assertThat(verifier.accounting(accounting(true), off))
                .as("OFF: answered without")
                .isEqualTo(OK);
        assertThat(verifier.accounting(accounting(false), optional)).isEqualTo(OK);
        assertThat(verifier.accounting(accounting(true), optional))
                .as("OPTIONAL: one there is answered with one")
                .isEqualTo(OK | RESPOND_WITH_MESSAGE_AUTHENTICATOR);
        assertThat(verifier.accounting(accounting(false), required))
                .as("REQUIRED: a missing one counts as failed")
                .isEqualTo(MESSAGE_AUTHENTICATOR_FAILED);
        assertThat(verifier.accounting(accounting(true), required)).isEqualTo(OK | RESPOND_WITH_MESSAGE_AUTHENTICATOR);
        assertThat(verifier.accounting(forged(accounting(true)), optional)).isEqualTo(AUTHENTICATOR_FAILED);
        assertThat(verifier.accounting(
                        accounting(false), nas(MessageAuthenticatorPolicy.OFF, MessageAuthenticatorPolicy.OFF)))
                .isEqualTo(OK);
    }

    @Test
    void anAccountingRequestWithAnotherSecretFailsItsAuthenticator() {
        RadiusPacket other = packet(PacketBuilder.accountingRequest(1)
                .secret("another")
                .uint32(40, 1)
                .build());
        assertThat(verifier.accounting(other, nas(MessageAuthenticatorPolicy.OFF, MessageAuthenticatorPolicy.OFF)))
                .isEqualTo(AUTHENTICATOR_FAILED);
    }

    @Test
    void accessFollowsTheEntrysPolicyAndEapAlwaysNeedsOne() {
        NasClient off = nas(MessageAuthenticatorPolicy.OFF, MessageAuthenticatorPolicy.OFF);
        NasClient required = nas(MessageAuthenticatorPolicy.OFF, MessageAuthenticatorPolicy.REQUIRED);

        assertThat(verifier.access(access(false, false), off)).isEqualTo(OK);
        assertThat(verifier.access(forged(access(true, false)), off))
                .as("OFF: a present one is not checked")
                .isEqualTo(OK);
        assertThat(verifier.access(access(false, false), required)).isEqualTo(MESSAGE_AUTHENTICATOR_MISSING);
        assertThat(verifier.access(access(true, false), required)).isEqualTo(OK);
        assertThat(verifier.access(forged(access(true, false)), required)).isEqualTo(MESSAGE_AUTHENTICATOR_FAILED);
        assertThat(verifier.access(access(false, true), off))
                .as("EAP needs one whatever the policy (RFC 3579)")
                .isEqualTo(MESSAGE_AUTHENTICATOR_MISSING);
        assertThat(verifier.access(forged(access(true, true)), off)).isEqualTo(MESSAGE_AUTHENTICATOR_FAILED);
        assertThat(verifier.access(access(true, true), off)).isEqualTo(OK);
    }

    @Test
    void statusServerAlwaysNeedsAValidOne() {
        NasClient off = nas(MessageAuthenticatorPolicy.OFF, MessageAuthenticatorPolicy.OFF);
        RadiusPacket signed = packet(PacketBuilder.statusServer(3)
                .secret(SECRET)
                .messageAuthenticator()
                .build());
        assertThat(verifier.statusServer(signed, off)).isEqualTo(OK);
        assertThat(verifier.statusServer(forged(signed), off)).isEqualTo(MESSAGE_AUTHENTICATOR_FAILED);
        assertThat(verifier.statusServer(
                        packet(PacketBuilder.statusServer(4).secret(SECRET).build()), off))
                .isEqualTo(MESSAGE_AUTHENTICATOR_MISSING);
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.eap;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class EapMsChapV2Test {

    @Test
    void aResponseReadsBackAsItWasBuiltAtAnyOffset() {
        byte[] peer = new byte[16];
        byte[] nt = new byte[24];
        for (int i = 0; i < 24; i++) {
            nt[i] = (byte) (i + 1);
            if (i < 16) {
                peer[i] = (byte) (100 + i);
            }
        }
        byte[] name = "alice".getBytes(StandardCharsets.US_ASCII);
        byte[] response = EapMsChapV2.response(9, peer, nt, name);
        assertThat(response[0]).isEqualTo((byte) EapMsChapV2.OP_RESPONSE);
        assertThat(((response[2] & 0xFF) << 8) | (response[3] & 0xFF))
                .as("MS-Length")
                .isEqualTo(response.length);

        EapMsChapV2.Response r = EapMsChapV2.parse(response, 0);
        assertThat(r.id()).isEqualTo(9);
        assertThat(r.peerChallenge()).isEqualTo(peer);
        assertThat(r.ntResponse()).isEqualTo(nt);
        assertThat(r.name()).isEqualTo(name);

        byte[] withType = new byte[1 + response.length]; // after an EAP type, as inside PEAP
        withType[0] = (byte) EapPacket.TYPE_MSCHAPV2;
        System.arraycopy(response, 0, withType, 1, response.length);
        assertThat(EapMsChapV2.parse(withType, 1).ntResponse()).isEqualTo(nt);
    }

    @Test
    void anythingElseIsNoResponse() {
        byte[] response = EapMsChapV2.response(1, new byte[16], new byte[24], new byte[0]);
        assertThat(EapMsChapV2.parse(java.util.Arrays.copyOf(response, response.length - 1), 0))
                .as("one byte short of the value")
                .isNull();
        byte[] success = response.clone();
        success[0] = EapMsChapV2.OP_SUCCESS;
        assertThat(EapMsChapV2.parse(success, 0)).isNull();
        byte[] size = response.clone();
        size[4] = 48;
        assertThat(EapMsChapV2.parse(size, 0)).as("another Value-Size").isNull();
    }

    @Test
    void twoResponsesWithTheSameBytesAreEqualAndTheirTextLeavesTheSecretsOut() {
        byte[] response =
                EapMsChapV2.response(3, new byte[16], new byte[24], "bob".getBytes(StandardCharsets.US_ASCII));
        EapMsChapV2.Response a = EapMsChapV2.parse(response, 0);
        EapMsChapV2.Response b = EapMsChapV2.parse(response.clone(), 0);
        assertThat(a).isEqualTo(b).hasSameHashCodeAs(b);
        assertThat(a)
                .isNotEqualTo(EapMsChapV2.parse(
                        EapMsChapV2.response(4, new byte[16], new byte[24], "bob".getBytes(StandardCharsets.US_ASCII)),
                        0));
        assertThat(a.toString()).isEqualTo("Response[id=3, name=3 bytes]");
    }
}

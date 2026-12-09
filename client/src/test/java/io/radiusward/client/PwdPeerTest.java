/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.eap.EapPwdKeys;
import io.radiusward.eap.P256;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import org.junit.jupiter.api.Test;

/** The peer checks the server's commit as RFC 5931 §2.8.5.1 asks, before it computes anything with it. */
class PwdPeerTest {

    private static final byte[] SERVER_ID = "server".getBytes(StandardCharsets.UTF_8);
    private static final byte[] TOKEN = {1, 2, 3, 4};

    /** The ID request: group 19, random function 1, PRF 1, the token, no preparation, the server's identity. */
    private static byte[] idRequest() {
        byte[] request = new byte[10 + SERVER_ID.length];
        request[0] = 1;
        request[2] = 19;
        request[3] = 1;
        request[4] = 1;
        System.arraycopy(TOKEN, 0, request, 5, 4);
        System.arraycopy(SERVER_ID, 0, request, 10, SERVER_ID.length);
        return request;
    }

    private static byte[] commitRequest(EapPwdKeys.Commit commit) {
        byte[] request = new byte[1 + EapPwdKeys.COMMIT_LENGTH];
        request[0] = 2;
        System.arraycopy(commit.encode(), 0, request, 1, EapPwdKeys.COMMIT_LENGTH);
        return request;
    }

    private static EapPwdKeys.Commit serverCommit() {
        P256.Point pwe = EapPwdKeys.passwordElement(
                "secret".getBytes(StandardCharsets.UTF_8), SERVER_ID, "alice".getBytes(StandardCharsets.UTF_8), TOKEN);
        return EapPwdKeys.commit(pwe, new SecureRandom());
    }

    @Test
    void aValidCommitIsAnsweredWithOurs() {
        PwdPeer peer = new PwdPeer(EapLogin.pwd("alice", "secret"));
        peer.answer(idRequest());
        byte[] answer = peer.answer(commitRequest(serverCommit()));
        assertThat(answer).hasSize(1 + EapPwdKeys.COMMIT_LENGTH);
        assertThat(answer[0]).isEqualTo((byte) 2);
    }

    @Test
    void aServerScalarOutOfRangeIsRefused() {
        EapPwdKeys.Commit valid = serverCommit();
        for (BigInteger scalar : new BigInteger[] {BigInteger.ONE, P256.N}) {
            PwdPeer peer = new PwdPeer(EapLogin.pwd("alice", "secret"));
            peer.answer(idRequest());
            EapPwdKeys.Commit bad = new EapPwdKeys.Commit(valid.privateValue(), valid.element(), scalar);
            assertThatThrownBy(() -> peer.answer(commitRequest(bad)))
                    .as("scalar " + scalar)
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("not valid");
        }
    }

    @Test
    void aServerElementOffTheCurveIsRefusedRatherThanThrowingANullPointer() {
        PwdPeer peer = new PwdPeer(EapLogin.pwd("alice", "secret"));
        peer.answer(idRequest());
        byte[] request = commitRequest(serverCommit());
        request[64] ^= 1; // the element's y no longer on the curve
        assertThatThrownBy(() -> peer.answer(request))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("not valid");
    }
}

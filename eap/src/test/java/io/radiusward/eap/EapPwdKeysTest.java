/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.eap;

import static org.assertj.core.api.Assertions.assertThat;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import org.junit.jupiter.api.Test;

/** EAP-pwd's cryptography: both sides derive the same element, Confirm values and MSK from the same password. */
class EapPwdKeysTest {

    private static final byte[] PASSWORD = "secret".getBytes(StandardCharsets.UTF_8);
    private static final byte[] SERVER = "radiusward".getBytes(StandardCharsets.UTF_8);
    private static final byte[] PEER = "alice".getBytes(StandardCharsets.UTF_8);
    private static final byte[] TOKEN = {1, 2, 3, 4};

    @Test
    void thePasswordElementIsOnTheCurveAndTheSameEachTime() {
        P256.Point pwe = EapPwdKeys.passwordElement(PASSWORD, SERVER, PEER, TOKEN);
        assertThat(P256.onCurve(pwe)).isTrue();
        assertThat(EapPwdKeys.passwordElement(PASSWORD, SERVER, PEER, TOKEN)).isEqualTo(pwe);
        assertThat(EapPwdKeys.passwordElement(PASSWORD, SERVER, PEER, new byte[] {9, 9, 9, 9}))
                .as("another token, another element")
                .isNotEqualTo(pwe);
    }

    @Test
    void anExchangeGivesBothSidesTheSameSecretConfirmsAndMsk() {
        SecureRandom random = new SecureRandom();
        P256.Point pwe = EapPwdKeys.passwordElement(PASSWORD, SERVER, PEER, TOKEN);
        BigInteger sPrivate = P256.randomScalar(random);
        BigInteger sMask = P256.randomScalar(random);
        BigInteger sScalar = sPrivate.add(sMask).mod(P256.N);
        P256.Point sElement = P256.negate(P256.multiply(pwe, sMask));
        BigInteger pPrivate = P256.randomScalar(random);
        BigInteger pMask = P256.randomScalar(random);
        BigInteger pScalar = pPrivate.add(pMask).mod(P256.N);
        P256.Point pElement = P256.negate(P256.multiply(pwe, pMask));
        BigInteger serverK = P256.multiply(P256.add(P256.multiply(pwe, pScalar), pElement), sPrivate)
                .x();
        BigInteger peerK = P256.multiply(P256.add(P256.multiply(pwe, sScalar), sElement), pPrivate)
                .x();
        assertThat(peerK).isEqualTo(serverK);

        byte[] serverConfirm = EapPwdKeys.confirm(serverK, sElement, sScalar, pElement, pScalar);
        byte[] peerConfirm = EapPwdKeys.confirm(peerK, pElement, pScalar, sElement, sScalar);
        assertThat(peerConfirm).as("each side confirms from its own view").isNotEqualTo(serverConfirm);
        byte[] serverMsk = EapPwdKeys.msk(serverK, peerConfirm, serverConfirm, pScalar, sScalar);
        byte[] peerMsk = EapPwdKeys.msk(peerK, peerConfirm, serverConfirm, pScalar, sScalar);
        assertThat(peerMsk).hasSize(64).isEqualTo(serverMsk);
    }

    @Test
    void theKdfGivesTheBitsAskedFor() {
        byte[] key = new byte[32];
        assertThat(EapPwdKeys.kdf(key, "label".getBytes(StandardCharsets.US_ASCII), 256))
                .hasSize(32);
        byte[] odd = EapPwdKeys.kdf(key, "label".getBytes(StandardCharsets.US_ASCII), 260);
        assertThat(odd).hasSize(33);
        assertThat(odd[32] & 0x0F).as("bits beyond 260 cleared").isZero();
        assertThat(EapPwdKeys.h(new byte[] {1})).hasSize(32);
    }

    private static final SecureRandom RANDOM = new SecureRandom();

    private static P256.Point pwe() {
        P256.Point pwe = EapPwdKeys.passwordElement(
                "secret".getBytes(StandardCharsets.UTF_8),
                "server".getBytes(StandardCharsets.UTF_8),
                "alice".getBytes(StandardCharsets.UTF_8),
                new byte[] {1, 2, 3, 4});
        assertThat(pwe).isNotNull();
        return pwe;
    }

    @Test
    void bothSidesCommitAndArriveAtTheSameSecretAndConfirms() {
        P256.Point pwe = pwe();
        EapPwdKeys.Commit server = EapPwdKeys.commit(pwe, RANDOM);
        EapPwdKeys.Commit peer = EapPwdKeys.commit(pwe, RANDOM);
        for (EapPwdKeys.Commit c : new EapPwdKeys.Commit[] {server, peer}) {
            assertThat(c.scalar()).isGreaterThan(BigInteger.ONE).isLessThan(P256.N);
            assertThat(P256.onCurve(c.element())).isTrue();
            assertThat(c.encode()).hasSize(EapPwdKeys.COMMIT_LENGTH);
            assertThat(c.toString())
                    .as("the private value stays out of logs")
                    .doesNotContain(c.privateValue().toString(16));
        }
        EapPwdKeys.PeerCommit peerAsSeen = EapPwdKeys.peerCommit(peer.encode(), 0, server);
        EapPwdKeys.PeerCommit serverAsSeen = EapPwdKeys.peerCommit(server.encode(), 0, peer);
        assertThat(peerAsSeen).isEqualTo(new EapPwdKeys.PeerCommit(peer.element(), peer.scalar()));
        BigInteger k = EapPwdKeys.sharedSecret(pwe, server, peerAsSeen);
        assertThat(EapPwdKeys.sharedSecret(pwe, peer, serverAsSeen)).isEqualTo(k);

        byte[] serverConfirm = EapPwdKeys.confirm(k, server.element(), server.scalar(), peer.element(), peer.scalar());
        byte[] peerConfirm = EapPwdKeys.confirm(k, peer.element(), peer.scalar(), server.element(), server.scalar());
        assertThat(serverConfirm).isNotEqualTo(peerConfirm);
        assertThat(EapPwdKeys.msk(k, peerConfirm, serverConfirm, peer.scalar(), server.scalar()))
                .hasSize(64);
    }

    @Test
    void aCommitThatRfc5931WouldRefuseIsRefused() {
        EapPwdKeys.Commit own = EapPwdKeys.commit(pwe(), RANDOM);
        byte[] good = EapPwdKeys.commit(pwe(), RANDOM).encode();
        assertThat(EapPwdKeys.peerCommit(good, 0, own)).isNotNull();
        assertThat(EapPwdKeys.peerCommit(java.util.Arrays.copyOf(good, good.length - 1), 0, own))
                .as("short")
                .isNull();
        for (BigInteger scalar :
                new BigInteger[] {BigInteger.ZERO, BigInteger.ONE, P256.N, P256.N.add(BigInteger.ONE)}) {
            byte[] bad = good.clone();
            System.arraycopy(P256.bytes(scalar.mod(BigInteger.TWO.pow(256))), 0, bad, 64, 32);
            assertThat(EapPwdKeys.peerCommit(bad, 0, own))
                    .as("scalar " + scalar)
                    .isNull();
        }
        byte[] offCurve = good.clone();
        offCurve[63] ^= 1; // y changed: no longer on the curve
        assertThat(EapPwdKeys.peerCommit(offCurve, 0, own))
                .as("element off the curve")
                .isNull();
        assertThat(EapPwdKeys.peerCommit(own.encode(), 0, own))
                .as("a reflection of ours")
                .isNull();
        assertThat(EapPwdKeys.peerCommit(own.encode(), 0, null))
                .as("nothing to reflect yet")
                .isNotNull();
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.verifier.netlogon;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.auth.Md4;
import java.time.Duration;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** Milestones 1–2 against a Samba AD domain controller: endpoint mapper, bind, secure-channel authentication. */
@Epic("Authentication")
@Feature("Active Directory over Netlogon")
@Link(
        name = "ADR 0025",
        url =
                "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0025-credential-verifiers-and-ldap.md")
class SecureChannelIT {

    static final Duration TIMEOUT = Duration.ofSeconds(5);

    @BeforeAll
    static void domainController() {
        SambaAd.start();
    }

    static int netlogonPort() throws Exception {
        return EndpointMapper.port(SambaAd.endpointMapper(), NetlogonClient.NETLOGON, 1, 0, TIMEOUT);
    }

    @Test
    void theEndpointMapperNamesNetlogonsPort() throws Exception {
        assertThat(netlogonPort()).isBetween(49152, 49155);
    }

    @Test
    void theMachineAccountEstablishesASecureChannel() throws Exception {
        SecureChannels.Channel channel = authenticate(SambaAd.MACHINE_PASSWORD);
        assertThat(channel.sessionKey).hasSize(16);
        assertThat(channel.negotiated & NetlogonClient.NEG_AES).isNotZero();
    }

    @Test
    void aWrongMachinePasswordIsRefused() throws Exception {
        assertThatThrownBy(() -> authenticate("wrong"))
                .isInstanceOf(NetlogonException.class)
                .hasMessageContaining("C0000022"); // STATUS_ACCESS_DENIED
    }

    /** An MS-CHAPv2 exchange as a client computes it: the challenge hash and the NT response (RFC 2759). */
    static byte[][] msChap2(String user, String password) throws Exception {
        byte[] peer = new byte[16];
        byte[] authenticator = new byte[16];
        new java.security.SecureRandom().nextBytes(peer);
        new java.security.SecureRandom().nextBytes(authenticator);
        java.security.MessageDigest sha = java.security.MessageDigest.getInstance("SHA-1");
        sha.update(peer);
        sha.update(authenticator);
        sha.update(user.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        byte[] challenge = java.util.Arrays.copyOf(sha.digest(), 8);
        return new byte[][] {challenge, NtResponse.of(challenge, NetlogonCrypto.ntHash(password))};
    }

    static byte[][] msChap2Unchecked(String user, String password) {
        try {
            return msChap2(user, password);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static SecureChannels.Channel authenticate(String machinePassword) throws Exception {
        return NetlogonClient.authenticate(
                SambaAd.mapped(netlogonPort()),
                TIMEOUT,
                "DC",
                SambaAd.MACHINE_ACCOUNT,
                SambaAd.MACHINE,
                NetlogonCrypto.ntHash(machinePassword));
    }

    private static NetlogonClient connection(SecureChannels.Channel channel) throws Exception {
        return new NetlogonClient(SambaAd.mapped(netlogonPort()), TIMEOUT, channel, "CORP", SambaAd.MACHINE);
    }

    static NetlogonClient channel() throws Exception {
        return connection(authenticate(SambaAd.MACHINE_PASSWORD));
    }

    private static boolean rightKey(NetlogonClient client) throws Exception {
        byte[][] r = msChap2("alice", "Alice-Passw0rd!");
        NetlogonClient.Logon logon = client.samLogon("DC", "CORP", "alice", r[0], r[1]);
        assertThat(logon.status()).isZero();
        return java.util.Arrays.equals(logon.userSessionKey(), Md4.digest(NetlogonCrypto.ntHash("Alice-Passw0rd!")));
    }

    /** What {@link SecureChannels} is there for: connections share a channel, a second channel spoils the first. */
    @Test
    void theDomainControllerKeepsTheNewestChannelsKeyOnly() throws Exception {
        SecureChannels.Channel first = authenticate(SambaAd.MACHINE_PASSWORD);
        try (NetlogonClient a = connection(first);
                NetlogonClient b = connection(first)) {
            assertThat(rightKey(a)).isTrue();
            assertThat(rightKey(b)).isTrue();
            assertThat(rightKey(a)).as("two connections over one channel").isTrue();
            authenticate(SambaAd.MACHINE_PASSWORD);
            assertThat(rightKey(a)).as("after another client authenticated").isFalse();
        }
    }

    @Test
    void networkLogonsOverTheSealedChannel() throws Exception {
        try (NetlogonClient client = channel()) {
            byte[][] good = msChap2("alice", "Alice-Passw0rd!");
            NetlogonClient.Logon logon;
            try {
                logon = client.samLogon("DC", "CORP", "alice", good[0], good[1]);
            } catch (java.io.IOException e) {
                java.nio.file.Files.writeString(java.nio.file.Path.of("target/samba.log"), SambaAd.logs());
                throw e;
            }
            assertThat(logon.status()).as("NTSTATUS").isZero();
            assertThat(logon.userSessionKey())
                    .as("MD4 of alice's NT hash")
                    .isEqualTo(Md4.digest(NetlogonCrypto.ntHash("Alice-Passw0rd!")));

            byte[][] wrong = msChap2("alice", "wrong");
            assertThat(client.samLogon("DC", "CORP", "alice", wrong[0], wrong[1])
                            .status())
                    .isEqualTo(NetlogonException.STATUS_WRONG_PASSWORD);
            byte[][] disabled = msChap2("carol", "Carol-Passw0rd!");
            assertThat(client.samLogon("DC", "CORP", "carol", disabled[0], disabled[1])
                            .status())
                    .isEqualTo(NetlogonException.STATUS_ACCOUNT_DISABLED);
            byte[][] unknown = msChap2("nobody", "x");
            assertThat(client.samLogon("DC", "CORP", "nobody", unknown[0], unknown[1])
                            .status())
                    .isNotZero();
            for (int i = 0; i < 5; i++) { // sequence numbers advance on both sides
                byte[][] again = msChap2("alice", "Alice-Passw0rd!");
                assertThat(client.samLogon("DC", "CORP", "alice", again[0], again[1])
                                .status())
                        .isZero();
            }
        }
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.StreamResponder;
import io.radiusward.testing.TestPki;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** RadiusClient over plain TCP (RFC 6613) and RadSec (RFC 6614): one connection, sent again only on a new one. */
class RadiusClientStreamTest {

    private static final byte[] SECRET = "stream-secret".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path dir;

    private static InetSocketAddress address(StreamResponder server) {
        String[] hostPort = server.address().split(":");
        return new InetSocketAddress(hostPort[0], Integer.parseInt(hostPort[1]));
    }

    private static Optional<Response> account(RadiusClient client) {
        return client.send(client.accountingRequest()
                .attribute(40, new byte[] {0, 0, 0, 1}) // Acct-Status-Type Start
                .attribute(44, "s-" + client.server().getPort())
                .attribute(1, "alice"));
    }

    @Test
    void overTcpEveryRequestGoesOnOneConnection() throws Exception {
        try (StreamResponder server = new StreamResponder(SECRET, null, 0);
                RadiusClient client = RadiusClient.tcp(address(server), SECRET)) {
            for (int i = 0; i < 3; i++) {
                Response r = account(client).orElseThrow();
                assertThat(r.code()).isEqualTo(RadiusCode.ACCOUNTING_RESPONSE);
                assertThat(r.attempts()).isEqualTo(1);
            }
            assertThat(server.connections)
                    .as("one connection, as a NAS keeps it")
                    .hasValue(1);
            assertThat(server.received).hasValue(3);
        }
    }

    @Test
    void aConnectionTheServerDropsIsReplacedAndTheRequestSentAgainOnTheNewOne() throws Exception {
        try (StreamResponder server = new StreamResponder(SECRET, null, 1); // drops the first after one packet
                RadiusClient client = RadiusClient.tcp(address(server), SECRET).timeout(Duration.ofSeconds(1))) {
            assertThat(account(client)).isPresent();
            Response second = account(client).orElseThrow();
            assertThat(second.attempts())
                    .as("its first connection was gone: sent again on a new one")
                    .isEqualTo(2);
            assertThat(server.connections).hasValue(2);
        }
    }

    @Test
    void aWrongSecretGetsNoAnswerItTrusts() throws Exception {
        try (StreamResponder server = new StreamResponder(SECRET, null, 0);
                RadiusClient client = RadiusClient.tcp(address(server), "another".getBytes(StandardCharsets.US_ASCII))
                        .timeout(Duration.ofMillis(300))
                        .retries(1)) {
            assertThat(account(client))
                    .as("the server ignores it, as RADIUS servers do")
                    .isEmpty();
            assertThat(server.connections)
                    .as("no answer: the retry went on a new connection")
                    .hasValue(2);
        }
    }

    @Test
    void overRadsecWithTheClientsCertificate() throws Exception {
        TestPki pki = new TestPki(dir, "radsec");
        byte[] radsec = RadiusClient.RADSEC_SECRET.getBytes(StandardCharsets.US_ASCII);
        try (StreamResponder server = new StreamResponder(radsec, TestPki.clientContext(pki.server, pki.ca), 0);
                RadiusClient client =
                        RadiusClient.radsec(address(server), TestPki.clientContext(pki.client("nas-1"), pki.ca))) {
            assertThat(account(client).orElseThrow().code()).isEqualTo(RadiusCode.ACCOUNTING_RESPONSE);
        }
    }

    @Test
    void aRefusedHandshakeFailsRatherThanLookingLikeNoAnswer() throws Exception {
        TestPki pki = new TestPki(dir, "radsec");
        TestPki stranger = new TestPki(dir, "stranger");
        byte[] radsec = RadiusClient.RADSEC_SECRET.getBytes(StandardCharsets.US_ASCII);
        try (StreamResponder server = new StreamResponder(radsec, TestPki.clientContext(pki.server, pki.ca), 0);
                RadiusClient client =
                        RadiusClient.radsec(address(server), TestPki.clientContext(stranger.client("nas-1"), pki.ca))) {
            assertThatThrownBy(() -> account(client))
                    .isInstanceOf(UncheckedIOException.class)
                    .hasMessageContaining("over RadSec");
        }
    }

    @Test
    void nobodyListeningFailsToConnect() {
        try (RadiusClient client = RadiusClient.tcp("127.0.0.1", 1, "s")) {
            assertThatThrownBy(() -> account(client))
                    .isInstanceOf(UncheckedIOException.class)
                    .hasMessageContaining("over TCP");
        }
    }
}

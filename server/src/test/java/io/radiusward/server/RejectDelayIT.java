/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.Await;
import java.io.File;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Access-Rejects held back (ADR 0057) and the authentication log (ADR 0058) on a running RADIUS server: a reject arrives
 * after the delay, an accept at once, a retransmission during the delay gets no second answer; both decisions are
 * logged with the reject's cause.
 */
@Epic("Authentication")
@Feature("Reject delay and authentication log")
@Link(
        name = "ADR 0057",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0057-reject-delay.md")
@Link(
        name = "ADR 0058",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0058-authentication-log.md")
class RejectDelayIT {

    @TempDir
    Path dir;

    private RadiusServer radiusServer;

    @AfterEach
    void stop() {
        if (radiusServer != null) {
            radiusServer.close();
        }
    }

    @Test
    void rejectsWaitAndEverythingIsLogged() throws Exception {
        Path users = Files.writeString(
                dir.resolve("users"),
                "nemo    Cleartext-Password := \"arctangent\"\n"
                        + "        Session-Timeout = 3600,\n"
                        + "        Filter-Id = \"staff\"\n");
        Config config = Config.of(Map.of(
                "auth.stores",
                "local",
                "auth.store.local.type",
                "file",
                "auth.store.local.path",
                users.toString(),
                "auth.plugins.dir",
                dir.resolve("no-plugins").toString(),
                "auth.reject.delay",
                "400ms",
                "auth.log.dir",
                dir.resolve("log").toString()));
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        ServerConfig c = UdpAgentTest.config(Duration.ZERO, 1024);
        radiusServer = RadiusServer.builder(
                        new ServerConfig(
                                c.serverId(),
                                "127.0.0.1",
                                0,
                                c.socketReceiveBuffer(),
                                c.clusterMembers(),
                                c.clusterBasePort(),
                                c.egressHost(),
                                c.profile(),
                                c.pendingCapacity(),
                                c.pendingTimeout(),
                                c.resubmitAfter(),
                                c.responseCacheTtl(),
                                c.dedicatedThreads(),
                                c.idleStrategy(),
                                new File(dir.toFile(), "aeron").getPath(),
                                c.dictionaryDir(),
                                c.debugResponseDelay()),
                        AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.OFF))
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(config, auth))
                .start();
        radiusServer.rejectDelay(RadiusServer.rejectDelay(config));
        radiusServer.authLog(config);

        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        try (DatagramSocket nas = new DatagramSocket(new InetSocketAddress(loopback, 0))) {
            nas.setSoTimeout(3_000);
            byte[] warmUp = AuthAgentTest.accessRequest(0, "arctangent", true, false);
            AuthAgentTest.assertSignedReplyTo(
                    exchange(nas, warmUp), warmUp, RadiusCode.ACCESS_ACCEPT); // loads the store
            byte[] good = AuthAgentTest.accessRequest(1, "arctangent", true, false);
            long start = System.nanoTime();
            AuthAgentTest.assertSignedReplyTo(exchange(nas, good), good, RadiusCode.ACCESS_ACCEPT);
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofMillis(300));

            byte[] wrong = AuthAgentTest.accessRequest(2, "wrong", true, false);
            start = System.nanoTime();
            nas.send(new DatagramPacket(wrong, wrong.length, loopback, radiusServer.authPort()));
            Thread.sleep(100);
            nas.send(new DatagramPacket(wrong, wrong.length, loopback, radiusServer.authPort())); // retransmitted
            AuthAgentTest.assertSignedReplyTo(receive(nas), wrong, RadiusCode.ACCESS_REJECT);
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isGreaterThanOrEqualTo(Duration.ofMillis(380));
            nas.setSoTimeout(300);
            assertThatThrownBy(() -> receive(nas))
                    .as("one answer for both copies")
                    .isInstanceOf(SocketTimeoutException.class);
        }
        Path day = dir.resolve("log");
        List<String> lines = Await.value(Duration.ofSeconds(5), "three lines in the auth log", () -> {
            List<String> written = logLines(day);
            return written.size() >= 3 ? written : null;
        });
        assertThat(lines).hasSize(3);
        assertThat(lines.get(0))
                .as("what decided and what the device got")
                .contains(
                        "\"user\":\"nemo\"",
                        "\"result\":\"accept\"",
                        "\"store\":\"local\"",
                        "\"replySummary\":\"Session-Timeout 3600 s · Filter-Id staff\"",
                        "\"oneTimeCode\":false");
        assertThat(lines.get(1)).contains("\"user\":\"nemo\"", "\"result\":\"accept\"");
        assertThat(lines.get(2))
                .contains(
                        "\"result\":\"reject\"",
                        "\"reason\":\"wrong password\"",
                        "\"method\":\"PAP\"",
                        "\"store\":\"local\"")
                .as("a reject gave the device nothing")
                .doesNotContain("\"replySummary\"")
                .doesNotContain("\"oneTimeCode\"");
        assertThat(radiusServer.metrics()).contains("result=\"rejects_delayed\"} 1");

        assertThatThrownBy(() -> RadiusServer.rejectDelay(Config.of(Map.of("auth.reject.delay", "6s"))))
                .isInstanceOf(ConfigException.class);
        assertThat(RadiusServer.rejectDelay(Config.of(Map.of()))).isEqualTo(Duration.ofSeconds(1));
    }

    private byte[] exchange(DatagramSocket nas, byte[] request) throws Exception {
        nas.send(new DatagramPacket(
                request, request.length, InetAddress.getByName("127.0.0.1"), radiusServer.authPort()));
        return receive(nas);
    }

    private static byte[] receive(DatagramSocket nas) throws Exception {
        byte[] in = new byte[4096];
        DatagramPacket p = new DatagramPacket(in, in.length);
        nas.receive(p);
        return Arrays.copyOf(in, p.getLength());
    }

    /** Every line of the daily auth log files so far; none while the directory does not exist yet. */
    private static List<String> logLines(Path day) {
        try (var files = Files.list(day)) {
            return files.flatMap(f -> {
                        try {
                            return Files.readAllLines(f).stream();
                        } catch (java.io.IOException e) {
                            throw new java.io.UncheckedIOException(e);
                        }
                    })
                    .toList();
        } catch (java.nio.file.NoSuchFileException e) {
            return List.of();
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}

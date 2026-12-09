/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.common.config.Config;
import java.io.File;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Starting a RADIUS server that fails on the way leaves nothing running. */
class ServerAssemblyTest {

    @TempDir
    Path dir;

    private ServerConfig config() {
        ServerConfig c = UdpAgentTest.config(Duration.ZERO, 1024);
        return new ServerConfig(
                c.serverId(),
                c.listenHost(),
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
                true, // dedicated threads: one per agent, so a leftover one is easy to see
                c.idleStrategy(),
                new File(dir.toFile(), "aeron").getPath(),
                c.dictionaryDir(),
                c.debugResponseDelay());
    }

    private static Map<String, String> relayTo(int port) {
        Map<String, String> settings = ProxyConfigTest.base();
        settings.put("home.a.coa", "true");
        settings.put("proxy.coa.port", Integer.toString(port));
        return settings;
    }

    private static Set<String> agentThreads() {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(Thread::isAlive)
                .map(Thread::getName)
                .filter(n -> n.contains("radius-udp")
                        || n.contains("auth-agent")
                        || n.contains("cluster-client")
                        || n.contains("access-worker")
                        || n.contains("coa-agent"))
                .collect(Collectors.toSet());
    }

    @Test
    void aFailureAfterTheThreadsStartedStopsThem() throws Exception {
        Set<String> before = agentThreads();
        try (DatagramSocket taken = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"))) {
            assertThatThrownBy(() -> RadiusServer.builder(
                                    config(), AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.REQUIRED))
                            .auth(new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10)))
                            .handler(context -> AccessHandler.ACCEPT)
                            .coa(CoaConfig.from(Config.of(Map.of("coa.enabled", "true"))))
                            .proxy(ProxyConfig.from(Config.of(relayTo(taken.getLocalPort()))))
                            .start())
                    .as("the CoA relay's port is taken: it fails after the agents' threads started")
                    .hasMessageContaining("cannot bind the CoA relay");
        }
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!agentThreads().equals(before) && System.nanoTime() < deadline) {
            Thread.sleep(50);
        }
        assertThat(agentThreads()).as("no agent or worker thread left running").isEqualTo(before);
    }

    @Test
    void aRelayWithoutCoaIsRefusedBeforeAnythingStarts() {
        Set<String> before = agentThreads();
        assertThatThrownBy(() -> RadiusServer.builder(
                                config(), AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.REQUIRED))
                        .auth(new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10)))
                        .handler(context -> AccessHandler.ACCEPT)
                        .proxy(ProxyConfig.from(Config.of(relayTo(13799))))
                        .start())
                .hasMessageContaining("home.<id>.coa needs coa.enabled");
        assertThat(agentThreads()).isEqualTo(before);
        assertThat(new File(dir.toFile(), "aeron"))
                .as("not even the media driver")
                .doesNotExist();
    }
}

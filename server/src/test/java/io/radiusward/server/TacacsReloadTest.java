/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * A reload that changes a TACACS+ device closes the connections it had (S4b). The new table is in use at once and the
 * closing happens when the agent next works: a connection the device opens in between is already one of the new
 * settings, and stays.
 */
class TacacsReloadTest {

    private TacacsAgent agent;

    @AfterEach
    void stop() {
        if (agent != null) {
            agent.onClose();
        }
    }

    private static TacacsConfig config(String key) {
        return new TacacsConfig(
                true,
                "127.0.0.1",
                -1,
                0,
                null,
                4,
                4,
                64 << 10,
                true,
                Duration.ofSeconds(10),
                1,
                Duration.ZERO,
                4,
                Duration.ofMinutes(2),
                Duration.ofMinutes(2),
                TacacsConfig.Authorization.NONE,
                16,
                Map.of("local", new TacacsConfig.Device(false, null, key.getBytes(StandardCharsets.US_ASCII))));
    }

    @Test
    void aConnectionOpenedAfterAReloadIsNotClosedWithTheOnesBeforeIt() throws Exception {
        NasRegistry registry = UdpAgentTest.registry(NasClient.MessageAuthenticatorPolicy.OPTIONAL);
        agent = new TacacsAgent(config("the-old-key"), registry, System::nanoTime, null, null, null, 1);
        agent.onStart();
        InetSocketAddress server = new InetSocketAddress("127.0.0.1", agent.localPort(false));

        try (Socket before = new Socket()) {
            before.connect(server);
            agent.doWork();
            assertThat(agent.openConnections()).isEqualTo(1);

            // the reload: local has a new key, so the connection it has must close
            TacacsDevices next = TacacsDevices.of(
                    registry,
                    Map.of(
                            "local",
                            new TacacsConfig.Device(false, null, "the-new-key".getBytes(StandardCharsets.US_ASCII))),
                    agent.devices());
            agent.devices(next);
            try (Socket after = new Socket()) { // local connects again before the agent has worked
                after.connect(server);
                agent.doWork(); // accepts it, then closes what the reload asked for
                assertThat(agent.get(false, TacacsAgent.Counter.CLOSED_BY_RELOAD))
                        .as("the one from before the reload, and only that one")
                        .isEqualTo(1);
                assertThat(agent.openConnections()).as("the new one stays").isEqualTo(1);
                assertThat(before.getInputStream().read())
                        .as("the old one was closed")
                        .isEqualTo(-1);

                agent.devices(TacacsDevices.of( // another reload, nothing of local changed: nothing closes
                        registry,
                        Map.of(
                                "local",
                                new TacacsConfig.Device(
                                        false, null, "the-new-key".getBytes(StandardCharsets.US_ASCII))),
                        agent.devices()));
                agent.doWork();
                assertThat(agent.openConnections()).isEqualTo(1);
                assertThat(agent.get(false, TacacsAgent.Counter.CLOSED_BY_RELOAD))
                        .isEqualTo(1);
            }
        }
    }
}

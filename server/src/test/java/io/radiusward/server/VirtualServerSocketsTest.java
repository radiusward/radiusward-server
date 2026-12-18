/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import io.radiusward.testing.Await;
import io.radiusward.testing.Ports;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** A UDP socket's virtual servers through reloads (ADR 0074, V5a): moved, drained, closed, moved back, retried. */
class VirtualServerSocketsTest {

    private final UdpReceiver first = new UdpReceiver("RADIUS accounting");
    private VirtualServerSockets sockets;

    @AfterEach
    void close() {
        if (sockets != null) {
            sockets.close();
        }
    }

    private static VirtualServers harbourOn(VirtualServers previous, int port) {
        Map<String, String> settings =
                new HashMap<>(Map.of("virtual-server.harbour.accounting.port", Integer.toString(port)));
        return VirtualServers.from(Config.of(settings), "127.0.0.1", 1813, -1, previous);
    }

    private VirtualServerSockets start(VirtualServers servers) throws Exception {
        first.open("127.0.0.1", 0, 0);
        sockets = VirtualServerSockets.of(
                first,
                (from, length) -> {},
                servers,
                "accounting",
                VirtualServers.VirtualServer::accountingPort,
                (from, route, length) -> {});
        sockets.openOthers(0);
        return sockets;
    }

    private List<String> states() {
        return sockets.ports().stream()
                .filter(p -> p.virtualServer() > 0)
                .map(p -> p.port() + ":" + p.state())
                .toList();
    }

    @Test
    void aMovedPortDrainsUntilClosedAndAMoveBackListensThereAgain() throws Exception {
        int a = Ports.freePort();
        int b = Ports.freePort();
        VirtualServers servers = harbourOn(null, a);
        int harbour = servers.named("harbour").index();
        start(servers);
        assertThat(sockets.localPort(harbour)).isEqualTo(a);

        sockets.plan(harbourOn(servers, b));
        sockets.receive(1);
        assertThat(sockets.localPort(harbour)).isEqualTo(b);
        assertThat(states()).containsExactlyInAnyOrder(a + ":DRAINING", b + ":LISTENING");
        try (DatagramSocket nas = new DatagramSocket()) { // a NAS not moved yet still sends to a
            nas.send(new java.net.DatagramPacket(new byte[20], 20, new InetSocketAddress("127.0.0.1", a)));
        }
        Await.until(Duration.ofSeconds(5), "the datagram on the draining port counted", () -> {
            try {
                sockets.receive(1);
            } catch (java.io.IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
            return sockets.ports().stream().anyMatch(p -> p.port() == a && p.requests() == 1);
        });

        sockets.plan(harbourOn(servers, a)); // back while a still drains: that socket listens again
        sockets.receive(1);
        assertThat(sockets.localPort(harbour)).isEqualTo(a);
        assertThat(states()).containsExactlyInAnyOrder(a + ":LISTENING", b + ":DRAINING");

        sockets.close(harbour, b);
        sockets.receive(1);
        assertThat(states()).containsExactly(a + ":LISTENING");
        sockets.close(harbour, a); // not draining: nothing closes
        sockets.receive(1);
        assertThat(states()).containsExactly(a + ":LISTENING");
    }

    @Test
    void aPortThatCouldNotBeBoundIsTriedAgainOnceFree() throws Exception {
        int a = Ports.freePort();
        VirtualServers servers = harbourOn(null, a);
        int harbour = servers.named("harbour").index();
        start(servers).retryEvery(Duration.ofMillis(50));
        int busy;
        try (DatagramSocket other = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0))) {
            busy = other.getLocalPort();
            sockets.plan(harbourOn(servers, busy));
            sockets.receive(1);
            assertThat(sockets.localPort(harbour)).as("the old one stays").isEqualTo(a);
            assertThat(states()).contains(busy + ":FAILED");
        }
        Await.until(Duration.ofSeconds(5), "the freed port taken without a reload", () -> {
            try {
                sockets.receive(1);
            } catch (java.io.IOException e) {
                throw new java.io.UncheckedIOException(e);
            }
            return sockets.localPort(harbour) == busy;
        });
        assertThat(states()).containsExactlyInAnyOrder(a + ":DRAINING", busy + ":LISTENING");
    }
}

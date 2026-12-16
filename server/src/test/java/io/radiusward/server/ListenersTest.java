/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.channels.DatagramChannel;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import org.junit.jupiter.api.Test;

/** One place for a transport agent's listeners, default's and every virtual server's (ADR 0074). */
class ListenersTest {

    @Test
    void listenersAreFoundByVirtualServerAndKindAndClosedOneByOne() throws Exception {
        Listeners listeners = new Listeners();
        try (Selector selector = Selector.open()) {
            ServerSocketChannel radsec = listeners.tcp(selector, "127.0.0.1", 0, 0, PortKind.RADSEC);
            ServerSocketChannel harbour = listeners.tcp(selector, "127.0.0.1", 0, 3, PortKind.TCP_AUTH);
            DatagramChannel dtls = DatagramChannel.open().bind(new java.net.InetSocketAddress("127.0.0.1", 0));
            listeners.add(3, PortKind.DTLS, dtls);

            int radsecPort = ((java.net.InetSocketAddress) radsec.getLocalAddress()).getPort();
            assertThat(listeners.localPort(0, PortKind.RADSEC)).isEqualTo(radsecPort);
            assertThat(listeners.localPort(3, PortKind.TCP_AUTH))
                    .isEqualTo(((java.net.InetSocketAddress) harbour.getLocalAddress()).getPort());
            assertThat(listeners.localPort(3, PortKind.DTLS)).isPositive();
            assertThat(listeners.localPort(3, PortKind.RADSEC))
                    .as("not harbour's")
                    .isEqualTo(-1);
            assertThat(listeners.localPort(0, PortKind.TCP_AUTH))
                    .as("not default's")
                    .isEqualTo(-1);
            assertThat(listeners.any(PortKind.TCP_AUTH)).isTrue();
            assertThat(listeners.any(PortKind.TACACS_TLS)).isFalse();
            assertThat(selector.keys())
                    .extracting(k -> k.attachment())
                    .as("the selector tells the agent what accepted")
                    .containsExactlyInAnyOrder(
                            new Listeners.Listener(0, PortKind.RADSEC, radsec),
                            new Listeners.Listener(3, PortKind.TCP_AUTH, harbour));

            harbour.close(); // one already closed: the others close all the same
            listeners.closeAll();
            assertThat(radsec.isOpen()).isFalse();
            assertThat(dtls.isOpen()).isFalse();
            assertThat(listeners.localPort(0, PortKind.RADSEC))
                    .as("closed: no port")
                    .isEqualTo(-1);
        }
    }

    @Test
    void aPortThatCannotBeBoundLeavesNothingOpen() throws Exception {
        Listeners listeners = new Listeners();
        try (Selector selector = Selector.open();
                ServerSocketChannel taken =
                        ServerSocketChannel.open().bind(new java.net.InetSocketAddress("127.0.0.1", 0))) {
            int port = ((java.net.InetSocketAddress) taken.getLocalAddress()).getPort();
            org.assertj.core.api.Assertions.assertThatThrownBy(
                            () -> listeners.tcp(selector, "127.0.0.1", port, 0, PortKind.RADSEC))
                    .isInstanceOf(java.io.IOException.class);
            assertThat(listeners.any(PortKind.RADSEC)).isFalse();
            assertThat(selector.keys()).isEmpty();
        }
    }
}

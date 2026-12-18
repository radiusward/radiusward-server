/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import io.radiusward.testing.Ports;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.channels.DatagramChannel;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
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
            listeners.add(3, PortKind.DTLS, "127.0.0.1", 0, dtls);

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
                    .extracting(k -> (Listeners.Listener) k.attachment())
                    .as("the selector tells the agent what accepted")
                    .extracting(l -> l.virtualServer() + ":" + l.kind() + ":"
                            + (l.channel() == radsec || l.channel() == harbour))
                    .containsExactlyInAnyOrder("0:RADSEC:true", "3:TCP_AUTH:true");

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

    // V5: a reload moves, adds and closes the virtual servers' stream listeners as it does their UDP sockets

    private final List<Listeners.Listener> closed = new ArrayList<>();

    private static VirtualServers servers(VirtualServers previous, String... keys) {
        Map<String, String> settings = new HashMap<>(Map.of("radsec.enabled", "true"));
        for (int i = 0; i < keys.length; i += 2) {
            settings.put(keys[i], keys[i + 1]);
        }
        return VirtualServers.from(Config.of(settings), "127.0.0.1", 1813, -1, previous);
    }

    private static VirtualServers harbourOn(VirtualServers previous, int radsecPort) {
        return servers(
                previous,
                "virtual-server.harbour.accounting.port",
                "0",
                "virtual-server.harbour.radsec.port",
                Integer.toString(radsecPort));
    }

    private void change(Listeners listeners, Selector selector, VirtualServers next) {
        listeners.plan(next);
        assertThat(listeners.changing()).isTrue();
        listeners.change(selector, EnumSet.of(PortKind.RADSEC), (v, l) -> null, closed::add);
        assertThat(listeners.changing()).isFalse();
    }

    private static List<String> states(Listeners listeners) {
        return listeners.ports().stream()
                .map(p -> p.port() + ":" + p.state())
                .sorted()
                .toList();
    }

    private static boolean accepts(int port) {
        try (Socket s = new Socket()) {
            s.connect(new InetSocketAddress("127.0.0.1", port), 1_000);
            return true;
        } catch (java.io.IOException e) {
            return false;
        }
    }

    @Test
    void aMovedPortKeepsAcceptingUntilClosedAndThenClosesWhatItAccepted() throws Exception {
        int first = Ports.freePort();
        int second = Ports.freePort();
        Listeners listeners = new Listeners();
        try (Selector selector = Selector.open()) {
            VirtualServers start = harbourOn(null, first);
            int harbour = start.named("harbour").index();
            ServerSocketChannel defaults = listeners.tcp(selector, "127.0.0.1", 0, 0, PortKind.RADSEC);
            ServerSocketChannel old = listeners.tcp(selector, "127.0.0.1", first, harbour, PortKind.RADSEC);

            change(listeners, selector, harbourOn(start, first));
            assertThat(states(listeners)).as("nothing moved: nothing changes").containsExactly(first + ":LISTENING");

            change(listeners, selector, harbourOn(start, second));
            assertThat(listeners.localPort(harbour, PortKind.RADSEC)).isEqualTo(second);
            assertThat(states(listeners)).containsExactlyInAnyOrder(first + ":DRAINING", second + ":LISTENING");
            assertThat(accepts(first)).as("devices not moved yet still connect").isTrue();
            assertThat(accepts(second)).isTrue();
            assertThat(closed).isEmpty();

            listeners.close(harbour, first);
            listeners.change(selector, EnumSet.of(PortKind.RADSEC), (v, l) -> null, closed::add);
            assertThat(closed)
                    .as("its connections closed with it: the move is over")
                    .extracting(Listeners.Listener::channel)
                    .containsExactly(old);
            assertThat(old.isOpen()).isFalse();
            assertThat(states(listeners)).containsExactly(second + ":LISTENING");
            assertThat(defaults.isOpen()).as("default's untouched").isTrue();
            listeners.closeAll();
        }
    }

    @Test
    void aMoveBackListensOnTheDrainingPortAgain() throws Exception {
        int first = Ports.freePort();
        int second = Ports.freePort();
        Listeners listeners = new Listeners();
        try (Selector selector = Selector.open()) {
            VirtualServers start = harbourOn(null, first);
            int harbour = start.named("harbour").index();
            listeners.tcp(selector, "127.0.0.1", first, harbour, PortKind.RADSEC);
            change(listeners, selector, harbourOn(start, second));
            change(listeners, selector, harbourOn(start, first));
            assertThat(listeners.localPort(harbour, PortKind.RADSEC)).isEqualTo(first);
            assertThat(states(listeners)).containsExactlyInAnyOrder(first + ":LISTENING", second + ":DRAINING");
            assertThat(closed).isEmpty();
            listeners.closeAll();
        }
    }

    @Test
    void aPortThatCannotBeBoundIsReportedAndTheOldOneStays() throws Exception {
        int first = Ports.freePort();
        int later = Ports.freePort();
        Listeners listeners = new Listeners();
        try (Selector selector = Selector.open();
                ServerSocketChannel taken = ServerSocketChannel.open().bind(new InetSocketAddress("127.0.0.1", 0))) {
            int busy = ((InetSocketAddress) taken.getLocalAddress()).getPort();
            VirtualServers start = harbourOn(null, first);
            int harbour = start.named("harbour").index();
            listeners.tcp(selector, "127.0.0.1", first, harbour, PortKind.RADSEC);

            change(listeners, selector, harbourOn(start, busy));
            assertThat(listeners.localPort(harbour, PortKind.RADSEC)).isEqualTo(first);
            assertThat(listeners.ports())
                    .filteredOn(p -> p.state() == Listeners.State.FAILED)
                    .singleElement()
                    .satisfies(p -> {
                        assertThat(p.port()).isEqualTo(busy);
                        assertThat(p.error()).startsWith("cannot listen for radsec on 127.0.0.1:" + busy);
                    });
            assertThat(accepts(first)).isTrue();

            change(listeners, selector, harbourOn(start, later));
            assertThat(states(listeners))
                    .as("the failed attempt is over")
                    .containsExactlyInAnyOrder(first + ":DRAINING", later + ":LISTENING");
            listeners.closeAll();
        }
    }

    @Test
    void aRemovedVirtualServerOrKindClosesItsListenersAndWhatTheyAccepted() throws Exception {
        Listeners listeners = new Listeners();
        try (Selector selector = Selector.open()) {
            VirtualServers start = servers(
                    null,
                    "virtual-server.harbour.accounting.port",
                    "0",
                    "virtual-server.harbour.radsec.port",
                    "0",
                    "virtual-server.marina.accounting.port",
                    "0",
                    "virtual-server.marina.radsec.port",
                    "0");
            int harbour = start.named("harbour").index();
            int marina = start.named("marina").index();
            ServerSocketChannel h = listeners.tcp(selector, "127.0.0.1", 0, harbour, PortKind.RADSEC);
            ServerSocketChannel m = listeners.tcp(selector, "127.0.0.1", 0, marina, PortKind.RADSEC);

            change(
                    listeners,
                    selector,
                    servers(
                            start,
                            "virtual-server.marina.accounting.port",
                            "0",
                            "virtual-server.marina.radsec.port",
                            "0"));
            assertThat(closed).extracting(Listeners.Listener::channel).containsExactly(h);
            assertThat(h.isOpen()).isFalse();
            assertThat(m.isOpen()).isTrue();

            change(listeners, selector, servers(start, "virtual-server.marina.accounting.port", "0"));
            assertThat(closed)
                    .as("a kind it no longer has: its devices cannot use it any more")
                    .extracting(Listeners.Listener::channel)
                    .containsExactly(h, m);
            assertThat(listeners.ports()).isEmpty();
        }
    }

    /**
     * A closed TCP listener refuses at once, before the agent selects again: a socket registered with a selector is
     * otherwise kept listening until its key is deregistered, and a device reconnecting as its connection closes would
     * be queued on a port about to go.
     */
    @Test
    void aClosedPortRefusesAtOnceBeforeItsConnectionsClose() throws Exception {
        int first = Ports.freePort();
        int second = Ports.freePort();
        Listeners listeners = new Listeners();
        try (Selector selector = Selector.open()) {
            VirtualServers start = harbourOn(null, first);
            int harbour = start.named("harbour").index();
            listeners.tcp(selector, "127.0.0.1", first, harbour, PortKind.RADSEC);
            change(listeners, selector, harbourOn(start, second));
            listeners.close(harbour, first);
            List<Boolean> acceptingWhileItsConnectionsClose = new ArrayList<>();
            listeners.change(
                    selector,
                    EnumSet.of(PortKind.RADSEC),
                    (v, l) -> null,
                    l -> acceptingWhileItsConnectionsClose.add(accepts(first)));
            assertThat(acceptingWhileItsConnectionsClose).containsExactly(false);
            listeners.closeAll();
        }
    }

    /** A port that could not be bound is tried again: when it is freed, the listener takes it without a reload. */
    @Test
    void aFailedPortIsTriedAgainOnceItIsFree() throws Exception {
        int first = Ports.freePort();
        Listeners listeners = new Listeners();
        listeners.retryEvery(java.time.Duration.ofMillis(50));
        try (Selector selector = Selector.open()) {
            VirtualServers start = harbourOn(null, first);
            int harbour = start.named("harbour").index();
            listeners.tcp(selector, "127.0.0.1", first, harbour, PortKind.RADSEC);
            int busy;
            try (ServerSocketChannel other = ServerSocketChannel.open().bind(new InetSocketAddress("127.0.0.1", 0))) {
                busy = ((InetSocketAddress) other.getLocalAddress()).getPort();
                change(listeners, selector, harbourOn(start, busy));
                assertThat(listeners.localPort(harbour, PortKind.RADSEC))
                        .as("the old one stays")
                        .isEqualTo(first);
            }
            io.radiusward.testing.Await.until(java.time.Duration.ofSeconds(5), "the freed port taken", () -> {
                if (listeners.changing()) {
                    listeners.change(selector, EnumSet.of(PortKind.RADSEC), (v, l) -> null, closed::add);
                }
                return listeners.localPort(harbour, PortKind.RADSEC) == busy;
            });
            assertThat(states(listeners)).containsExactlyInAnyOrder(first + ":DRAINING", busy + ":LISTENING");
            listeners.closeAll();
        }
    }

    /** A port another virtual server drains is taken as soon as that one is closed, not at the next reload. */
    @Test
    void aPortWaitingForADrainingOneIsTakenWhenItCloses() throws Exception {
        int first = Ports.freePort();
        int second = Ports.freePort();
        Listeners listeners = new Listeners();
        try (Selector selector = Selector.open()) {
            VirtualServers start = harbourOn(null, first);
            int harbour = start.named("harbour").index();
            listeners.tcp(selector, "127.0.0.1", first, harbour, PortKind.RADSEC);
            VirtualServers moved = servers(
                    start,
                    "virtual-server.harbour.accounting.port",
                    "0",
                    "virtual-server.harbour.radsec.port",
                    Integer.toString(second),
                    "virtual-server.marina.accounting.port",
                    "0",
                    "virtual-server.marina.radsec.port",
                    Integer.toString(first));
            int marina = moved.named("marina").index();
            change(listeners, selector, moved);
            assertThat(listeners.localPort(marina, PortKind.RADSEC))
                    .as("harbour still drains it")
                    .isEqualTo(-1);

            listeners.close(harbour, first);
            listeners.change(selector, EnumSet.of(PortKind.RADSEC), (v, l) -> null, closed::add);
            assertThat(listeners.localPort(marina, PortKind.RADSEC)).isEqualTo(first);
            listeners.closeAll();
        }
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.channels.NetworkChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.ServerSocketChannel;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The listening sockets of a transport agent (RadSec and plain TCP, DTLS, TACACS+): {@code default}'s and each virtual
 * server's alike (ADR 0074), each known by its virtual server and {@link PortKind}. Opened on the agent's thread at
 * start; looked up from any thread; closed one by one, so one that fails to close never keeps the others open.
 */
final class Listeners {

    private static final Logger LOG = LogManager.getLogger(Listeners.class);

    /** One listening socket, attached to its selection key so the agent knows what accepted a connection. */
    record Listener(int virtualServer, PortKind kind, NetworkChannel channel) {}

    private final List<Listener> all = new CopyOnWriteArrayList<>(); // written at start, read from any thread

    /**
     * A TCP listener of {@code virtualServer} for {@code kind} on {@code host:port}, bound and registered with
     * {@code selector} for accepting; nothing left open when binding fails.
     */
    ServerSocketChannel tcp(Selector selector, String host, int port, int virtualServer, PortKind kind)
            throws IOException {
        ServerSocketChannel channel = ServerSocketChannel.open();
        try {
            channel.bind(new InetSocketAddress(host, port), 128);
            channel.configureBlocking(false);
            Listener listener = new Listener(virtualServer, kind, channel);
            channel.register(selector, SelectionKey.OP_ACCEPT, listener);
            all.add(listener);
            return channel;
        } catch (IOException | RuntimeException e) {
            channel.close();
            throw e;
        }
    }

    /** A socket bound and registered elsewhere (DTLS's), to be found and closed with the rest. */
    void add(int virtualServer, PortKind kind, NetworkChannel channel) {
        all.add(new Listener(virtualServer, kind, channel));
    }

    /** The port {@code virtualServer} listens on for {@code kind}, as bound; -1 for none. */
    int localPort(int virtualServer, PortKind kind) {
        for (Listener l : all) {
            if (l.virtualServer() == virtualServer && l.kind() == kind) {
                try {
                    return ((InetSocketAddress) l.channel().getLocalAddress()).getPort();
                } catch (IOException | RuntimeException e) {
                    return -1;
                }
            }
        }
        return -1;
    }

    /** Whether any virtual server listens for {@code kind}. */
    boolean any(PortKind kind) {
        return all.stream().anyMatch(l -> l.kind() == kind);
    }

    /** Closes every listener, each on its own: after a start that failed midway, whatever was opened. */
    void closeAll() {
        for (Listener l : all) {
            try {
                l.channel().close();
            } catch (IOException | RuntimeException e) {
                LOG.warn(
                        "closing the {} listener of virtual server {}: {}",
                        l.kind().wireName,
                        l.virtualServer(),
                        e.toString());
            }
        }
    }
}

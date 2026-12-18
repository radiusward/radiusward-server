/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.client.PacketBuilder;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusPacket;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.Selector;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.agrona.DirectBuffer;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * A stream to a home server that fails when written to, before its close was noticed by a read: the requests that
 * waited on it are lost with it, as when the read side notices, and go out once more on a new connection.
 */
class ProxyStreamFailureTest {

    private static final byte[] NAS_SECRET = "nas-secret".getBytes(StandardCharsets.US_ASCII);

    /** A home server's connection that records what is written and fails where the test says. */
    private static final class Connection implements HomeConnection {
        boolean open;
        int connects;
        int closes;
        int writes;
        /** The write, counted from 0, that fails; -1: none. */
        int failAt = -1;

        boolean failEvery;
        final List<Integer> sent = new ArrayList<>(); // the identifiers written, in order

        @Override
        public boolean open() {
            return open;
        }

        @Override
        public void connect(Selector selector) {
            open = true;
            connects++;
        }

        @Override
        public boolean send(DirectBuffer packet, int offset, int length) throws IOException {
            if (writes++ == failAt || failEvery) {
                throw new IOException("Broken pipe");
            }
            sent.add(packet.getByte(offset + 1) & 0xFF);
            return true;
        }

        @Override
        public void onSelected(TlsClient.Packets packets) {}

        @Override
        public void close() {
            if (open) {
                closes++;
            }
            open = false;
        }
    }

    private final Connection connection = new Connection();
    private Proxy proxy;
    private ProxyConfig config;
    private final NasClient nas = NasClient.builder("nas", 1)
            .network(0x7F000001, 32)
            .secret(NAS_SECRET)
            .build();

    private void start() throws IOException {
        Map<String, String> settings = ProxyConfigTest.base();
        settings.put("home.a.transport", "tcp");
        settings.put("pool.p.servers", "a");
        settings.put("proxy.timeout", "30s"); // nothing times out during the test
        config = ProxyConfig.from(Config.of(settings));
        proxy = new Proxy(
                config,
                new Proxy.Replies() {
                    @Override
                    public void reply(
                            ByteBuffer buffer,
                            UnsafeBuffer view,
                            int length,
                            InetSocketAddress to,
                            long route,
                            long key) {}

                    @Override
                    public void drop(long cacheKey) {}
                },
                false,
                null,
                home -> home.name().equals("a") ? connection : null);
        proxy.open("127.0.0.1");
    }

    @AfterEach
    void stop() throws Exception {
        if (proxy != null) {
            proxy.close();
        }
    }

    /** Offers one Access-Request of the proxied realm; whether the proxy took it. */
    private boolean offer(int identifier) {
        byte[] bytes = PacketBuilder.accessRequest(identifier)
                .attribute(1, "user" + identifier + "@partner.example")
                .secret(NAS_SECRET)
                .build();
        RadiusPacket request = new RadiusPacket();
        UnsafeBuffer buffer = new UnsafeBuffer(bytes);
        request.wrap(buffer, 0, bytes.length);
        byte[] name = ("user" + identifier + "@partner.example").getBytes(StandardCharsets.UTF_8);
        ProxyConfig.Realm realm = config.realmOf(new UnsafeBuffer(name), 0, name.length);
        return proxy.offer(request, realm, nas, new InetSocketAddress("127.0.0.1", 40_000), 0, identifier, 1_000)
                == Proxy.TAKEN;
    }

    @Test
    void aWriteThatFailsSendsWhatWaitedOnTheConnectionAgainOnANewOne() throws Exception {
        start();
        assertThat(offer(1)).isTrue();
        assertThat(connection.sent).hasSize(1);
        int first = connection.sent.get(0);
        assertThat(connection.connects).isEqualTo(1);

        connection.failAt = connection.writes; // the home server closed it: the next write finds out
        assertThat(offer(2)).isTrue();
        assertThat(connection.closes).isEqualTo(1);
        assertThat(connection.connects).as("a new connection").isEqualTo(2);
        assertThat(connection.sent)
                .as("the request written before the close, and the one whose write failed, on the new connection")
                .hasSize(3);
        assertThat(connection.sent.get(1))
                .as("the one lost with the old connection, again")
                .isEqualTo(first);
        assertThat(connection.sent.get(2)).isNotEqualTo(first);

        assertThat(offer(3)).isTrue();
        assertThat(connection.sent).as("the connection goes on").hasSize(4);
        assertThat(connection.connects).isEqualTo(2);
    }

    /** A home server that is down fails every write: each waiting request is tried once more, not for ever. */
    @Test
    void aHomeServerThatStaysDownIsNotRetriedWithoutEnd() throws Exception {
        start();
        for (int i = 1; i <= 100; i++) {
            assertThat(offer(i)).isTrue();
        }
        assertThat(connection.sent).hasSize(100);
        connection.failEvery = true;
        int writesBefore = connection.writes;
        assertThat(offer(101)).isTrue();
        assertThat(connection.writes - writesBefore)
                .as("its own write, then one more try for each of the 101 waiting: bounded, and no deep recursion")
                .isLessThanOrEqualTo(1 + 101);
        assertThat(connection.open).isFalse();

        connection.failEvery =
                false; // it is back: a new request connects and goes out; nothing old is sent a third time
        writesBefore = connection.writes;
        assertThat(offer(102)).isTrue();
        assertThat(connection.writes - writesBefore).isEqualTo(1);
    }
}

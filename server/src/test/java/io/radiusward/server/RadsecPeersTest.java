/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.TestPki;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import org.agrona.concurrent.UnsafeBuffer;
import org.agrona.concurrent.ringbuffer.RingBuffer;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Which NAS entry a RadSec or DTLS peer belongs to, by its address and certificate, and which agent each packet it sends
 * goes to: TLS handshakes in memory and the agents' rings, no socket.
 */
class RadsecPeersTest {

    private static final byte[] SECRET = "radsec".getBytes(StandardCharsets.US_ASCII);
    private static final InetSocketAddress FROM_ROUTER = new InetSocketAddress("127.0.0.1", 40000);
    private static final InetSocketAddress FROM_ELSEWHERE = new InetSocketAddress("127.0.0.9", 40000);

    @TempDir
    static Path dir;

    private static TestPki pki;
    private static SSLContext serverContext;

    private final NasClient router = NasClient.builder("router", 1)
            .network(0x7F000001, 32)
            .secret(SECRET)
            .build();
    private final NasClient udpOnly = NasClient.builder("udp-only", 2)
            .network(0x7F000002, 32)
            .secret(SECRET)
            .build();
    private final NasClient roaming = NasClient.builder("roaming", 3)
            .network(0, -1) // identified by its certificate alone
            .secret(SECRET)
            .build();
    private final NasRegistry registry = NasRegistry.of(List.of(router, udpOnly, roaming));
    private final RadsecLink link = new RadsecLink(new NasClient[] {router, roaming});
    private final Map<String, Integer> indexes = Map.of("router", 0, "roaming", 1);
    private final EnumCounters<RadsecAgent.Counter> counters = new EnumCounters<>(RadsecAgent.Counter.class);

    @BeforeAll
    static void pki() throws Exception {
        pki = new TestPki(dir, "radsec-peers");
        serverContext = TestPki.clientContext(pki.server, pki.ca); // the server's key and trust in the same CA
    }

    private static Map<String, RadsecConfig.Client> clients(String routerIdentity, String roamingIdentity) {
        return Map.of(
                "router", new RadsecConfig.Client(SECRET, routerIdentity),
                "roaming", new RadsecConfig.Client(SECRET, roamingIdentity));
    }

    private int nasOf(SSLEngine engine, InetSocketAddress from, Map<String, RadsecConfig.Client> clients)
            throws Exception {
        return new RadsecPeers(registry, link, true)
                .nasOf(engine, from, clients, indexes, List.of(roaming), "RadSec", counters);
    }

    @Test
    void aPeerBelongsToTheEntryOfItsAddress() throws Exception {
        SSLEngine engine = handshake(pki.client("anything"));
        assertThat(nasOf(engine, FROM_ROUTER, clients(null, "roamer"))).isZero();
        assertThat(counters.get(RadsecAgent.Counter.NAS_REFUSED)).isZero();
    }

    @Test
    void theEntrysIdentityMustBeInTheCertificate() throws Exception {
        assertThat(nasOf(handshake(pki.client("edge-1")), FROM_ROUTER, clients("edge-1", "roamer")))
                .isZero();
        assertThatThrownBy(() -> nasOf(handshake(pki.client("edge-2")), FROM_ROUTER, clients("edge-1", "roamer")))
                .isInstanceOf(RadsecPeers.Refused.class);
        assertThat(counters.get(RadsecAgent.Counter.NAS_REFUSED)).isEqualTo(1);
    }

    @Test
    void aPeerFromNoAllowedAddressIsFoundByItsCertificateAlone() throws Exception {
        assertThat(nasOf(handshake(pki.client("roamer")), FROM_ELSEWHERE, clients(null, "roamer")))
                .isEqualTo(1);
        assertThat(nasOf(
                        handshake(pki.client("roamer")),
                        new InetSocketAddress("127.0.0.2", 1),
                        clients(null, "roamer")))
                .as("an entry that does not allow the transport does not stop it")
                .isEqualTo(1);
    }

    @Test
    void aPeerThatNoEntryAllowsIsRefused() throws Exception {
        assertThatThrownBy(() -> nasOf(handshake(pki.client("stranger")), FROM_ELSEWHERE, clients(null, "roamer")))
                .isInstanceOf(RadsecPeers.Refused.class);
        assertThatThrownBy(() -> nasOf(handshake(null), FROM_ROUTER, clients(null, "roamer")))
                .as("no client certificate")
                .isInstanceOf(RadsecPeers.Refused.class);
        assertThat(counters.get(RadsecAgent.Counter.NAS_REFUSED)).isEqualTo(2);
    }

    @Test
    void eachPacketGoesToTheAgentThatDecidesIt() {
        RadsecPeers peers = new RadsecPeers(registry, link, true);
        UnsafeBuffer packet = new UnsafeBuffer(new byte[20]);
        assertThat(peers.forward(7, 0, packet, RadiusCode.ACCESS_REQUEST, 0, 20, counters, false))
                .isTrue();
        assertThat(peers.forward(7, 0, packet, RadiusCode.ACCOUNTING_REQUEST, 0, 20, counters, false))
                .isTrue();
        assertThat(peers.forward(7, 0, packet, RadiusCode.STATUS_SERVER, 0, 20, counters, false))
                .isTrue();
        assertThat(peers.forward(7, 0, packet, RadiusCode.STATUS_SERVER, 0, 20, counters, true))
                .as("on the plain TCP accounting port")
                .isTrue();
        assertThat(peers.forward(7, 0, packet, DynamicAuthorization.COA_ACK, 0, 20, counters, false))
                .isTrue();

        assertThat(routes(link.toAuth)).containsExactly(7L, 7L);
        assertThat(routes(link.toAccounting)).containsExactly(7L, 7L);
        assertThat(link.fromNas.read((type, buffer, index, length) ->
                        assertThat(buffer.getInt(index)).isZero()))
                .as("the CoA answer, with its NAS index")
                .isEqualTo(1);
        assertThat(counters.get(RadsecAgent.Counter.REQUESTS)).isEqualTo(4);
        assertThat(counters.get(RadsecAgent.Counter.COA_ANSWERS)).isEqualTo(1);
    }

    @Test
    void accessRequestsAreNotHandledWithoutAuthentication() {
        RadsecPeers peers = new RadsecPeers(registry, link, false);
        UnsafeBuffer packet = new UnsafeBuffer(new byte[20]);
        assertThat(peers.forward(7, 0, packet, RadiusCode.ACCESS_REQUEST, 0, 20, counters, false))
                .isTrue();
        assertThat(peers.forward(7, 0, packet, RadiusCode.STATUS_SERVER, 0, 20, counters, false))
                .isTrue();
        assertThat(peers.forward(7, 0, packet, RadiusCode.ACCESS_ACCEPT, 0, 20, counters, false))
                .isTrue();
        assertThat(routes(link.toAuth)).isEmpty();
        assertThat(routes(link.toAccounting)).as("Status-Server to accounting").containsExactly(7L);
        assertThat(counters.get(RadsecAgent.Counter.NOT_HANDLED)).isEqualTo(2);
    }

    @Test
    void aFullRingKeepsThePacketUncounted() {
        RadsecPeers peers = new RadsecPeers(registry, link, true);
        UnsafeBuffer packet = new UnsafeBuffer(new byte[4096]);
        int sent = 0;
        while (peers.forward(sent, 0, packet, RadiusCode.ACCOUNTING_REQUEST, 0, 4096, counters, false)) {
            sent++;
        }
        assertThat(sent).isPositive();
        assertThat(counters.get(RadsecAgent.Counter.REQUESTS))
                .as("the refused one is counted when it goes through")
                .isEqualTo(sent);
    }

    private static java.util.List<Long> routes(RingBuffer ring) {
        java.util.List<Long> routes = new java.util.ArrayList<>();
        ring.read((type, buffer, index, length) -> routes.add(buffer.getLong(index)));
        return routes;
    }

    /** The server's engine after a handshake in memory with a client presenting {@code client} (none: {@code null}). */
    private static SSLEngine handshake(TestPki.Issued client) throws Exception {
        SSLEngine server = serverContext.createSSLEngine();
        server.setUseClientMode(false);
        server.setWantClientAuth(true); // so a client without a certificate gets through to nasOf
        SSLEngine peer = TestPki.clientContext(client, pki.ca).createSSLEngine("localhost", 2083);
        peer.setUseClientMode(true);
        int size = 4 * server.getSession().getPacketBufferSize();
        ByteBuffer toServer = ByteBuffer.allocate(size);
        ByteBuffer toPeer = ByteBuffer.allocate(size);
        ByteBuffer plain = ByteBuffer.allocate(server.getSession().getApplicationBufferSize());
        ByteBuffer empty = ByteBuffer.allocate(0);
        server.beginHandshake();
        peer.beginHandshake();
        for (int i = 0; i < 1000 && !(done(server) && done(peer)); i++) {
            step(peer, empty, toServer, toPeer, plain);
            step(server, empty, toPeer, toServer, plain);
        }
        assertThat(done(server) && done(peer)).as("handshake").isTrue();
        return server;
    }

    private static boolean done(SSLEngine e) {
        HandshakeStatus s = e.getHandshakeStatus();
        return s == HandshakeStatus.NOT_HANDSHAKING || s == HandshakeStatus.FINISHED;
    }

    /** One move of an engine: run its tasks, read what the other sent, write what it wants to send. */
    private static void step(SSLEngine e, ByteBuffer empty, ByteBuffer out, ByteBuffer in, ByteBuffer plain)
            throws Exception {
        Runnable task;
        while ((task = e.getDelegatedTask()) != null) {
            task.run();
        }
        in.flip();
        while (in.hasRemaining() && e.getHandshakeStatus() == HandshakeStatus.NEED_UNWRAP) {
            if (e.unwrap(in, plain).bytesConsumed() == 0) {
                break;
            }
            while ((task = e.getDelegatedTask()) != null) {
                task.run();
            }
        }
        in.compact();
        while (e.getHandshakeStatus() == HandshakeStatus.NEED_WRAP) {
            if (e.wrap(empty, out).bytesProduced() == 0) {
                break; // the other side reads first
            }
        }
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.client.PacketBuilder;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusPacket;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * CoA and Disconnect-Requests from a home server relayed to the NAS and its answer back (RFC 5176 §3.1, ADR 0043), with
 * the test as both home server and NAS over loopback UDP: the request checked with the home server's secret, sent on
 * without Proxy-State and Message-Authenticator, the NAS's answer back with the Proxy-State and signed, NAKs with
 * Error-Cause when no NAS is found or none answers, and a retransmission answered again.
 */
class CoaRelayTest {

    private static final byte[] HOME_SECRET = "home-secret".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NAS_SECRET = "nas-secret".getBytes(StandardCharsets.US_ASCII);
    private static final int NAS_IP_ADDRESS = 4;
    private static final int CALLING_STATION_ID = 31;
    private static final int PROXY_STATE = 33;
    private static final int ERROR_CAUSE = 101;

    private final RadiusAuthenticator authenticator = new RadiusAuthenticator();
    private final List<AutoCloseable> open = new ArrayList<>();
    private DynamicAuthorization sender;
    private DatagramChannel nas;
    private DatagramChannel home;
    private CoaRelay relay;
    private final ClusterQueries queries = new ClusterQueries();
    private static final int USER_NAME = 1;
    private static final String USER = "erin@partner.example";

    @AfterEach
    void close() throws Exception {
        if (relay != null) {
            relay.close();
        }
        if (sender != null) {
            sender.onClose();
        }
        for (AutoCloseable c : open) {
            c.close();
        }
    }

    /** The relay, a fake NAS 127.0.0.1 answers for, and a home server at {@code homeAddress} allowed to send CoA. */
    private void start(String homeAddress) throws Exception {
        nas = open(DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0)));
        nas.configureBlocking(false);
        home = open(DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0)));
        home.configureBlocking(false);
        NasClient router = NasClient.builder("router", 1)
                .network(0x7F000001, 32)
                .secret(NAS_SECRET)
                .messageAuthenticator(NasClient.MessageAuthenticatorPolicy.OFF)
                .build();
        int nasPort = ((InetSocketAddress) nas.getLocalAddress()).getPort();
        CoaConfig coaConfig = new CoaConfig(
                true, Duration.ofMillis(50), 1, null, Map.of("router", new CoaConfig.Target(null, nasPort, null)));
        sender = new DynamicAuthorization(coaConfig, "127.0.0.1", null);
        sender.onStart();
        CoaService coa = new CoaService(
                coaConfig,
                NasRegistry.of(List.of(router)),
                queries,
                sender,
                HandlerFixture.DICTIONARY,
                new RadsecLink(new NasClient[0]),
                null);
        Map<String, String> settings = new HashMap<>(Map.of(
                "proxy.enabled", "true",
                "proxy.coa.port", "0",
                "home.h.address", homeAddress + ":1812",
                "home.h.secret", new String(HOME_SECRET, StandardCharsets.US_ASCII),
                "home.h.coa", "true",
                "pool.p.servers", "h",
                "realm.partner.name", "partner.example",
                "realm.partner.pool", "p"));
        settings.putAll(Map.of( // another home server and its realm
                "home.o.address", "127.0.0.7:1812",
                "home.o.secret", "other-secret",
                "pool.q.servers", "o",
                "realm.other.name", "other.example",
                "realm.other.pool", "q"));
        java.nio.file.Path ca = java.nio.file.Files.createTempFile("coa-relay-ca", ".pem");
        ca.toFile().deleteOnExit();
        settings.putAll(Map.of( // every other realm goes to home server h's pool; one is found in DNS instead
                "realm.any.name", "*",
                "realm.any.pool", "p",
                "realm.roam.name", "roam.example",
                "realm.roam.discover", "true",
                "proxy.discovery.tls.ca", ca.toString()));
        relay = new CoaRelay(ProxyConfig.from(Config.of(settings)), coa, "127.0.0.1");
        relay.start();
    }

    private <T extends AutoCloseable> T open(T c) {
        open.add(c);
        return c;
    }

    /**
     * A CoA-Request from the home server for one of its realm's users and the NAS at 127.0.0.1, with a Proxy-State and
     * its Message-Authenticator. The cluster, asked for the user's sessions, knows none ({@link #noSessions}): the
     * NAS entry of the NAS-IP-Address is taken.
     */
    private byte[] request(int identifier, byte[] secret) {
        return request(identifier, secret, USER);
    }

    /** @param user the User-Name; {@code null}: none */
    private byte[] request(int identifier, byte[] secret, String user) {
        PacketBuilder b = PacketBuilder.request(DynamicAuthorization.COA_REQUEST, identifier)
                .secret(secret);
        if (user != null) {
            b.attribute(USER_NAME, user);
        }
        return b.attribute(CALLING_STATION_ID, "00-11-22-33-44-55")
                .ipv4(NAS_IP_ADDRESS, "127.0.0.1")
                .attribute(PROXY_STATE, new byte[] {9, 9})
                .messageAuthenticator()
                .build();
    }

    private void send(byte[] request) throws Exception {
        home.send(ByteBuffer.wrap(request), new InetSocketAddress("127.0.0.1", relay.port()));
    }

    /**
     * Drives the CoA sender while waiting for the home server's answer; the NAS answers each request with {@code code}
     * (0: stays silent). The answer, or {@code null} if none came; {@code atNas} gets what the NAS received.
     */
    private byte[] answer(int code, List<byte[]> atNas) throws Exception {
        ByteBuffer in = ByteBuffer.allocate(4096);
        for (int i = 0; i < 500; i++) {
            noSessions();
            sender.doWork();
            in.clear();
            InetSocketAddress from = (InetSocketAddress) nas.receive(in);
            if (from != null) {
                byte[] got = Arrays.copyOf(in.array(), in.position());
                atNas.add(got);
                if (code != 0) {
                    nas.send(
                            ByteBuffer.wrap(PacketBuilder.reply(code, got)
                                    .secret(NAS_SECRET)
                                    .build()),
                            from);
                }
            }
            in.clear();
            if (home.receive(in) != null) {
                return Arrays.copyOf(in.array(), in.position());
            }
            Thread.sleep(2);
        }
        return null;
    }

    /** The cluster's side of the session queries: every user asked for has no session. */
    private void noSessions() {
        queries.requests().read((type, buffer, offset, length) -> {
            long correlation = buffer.getLong(offset + io.radiusward.protocol.MessageHeaderEncoder.ENCODED_LENGTH);
            UnsafeBuffer report = new UnsafeBuffer(new byte[64]);
            io.radiusward.protocol.UserSessionsReportEncoder e = new io.radiusward.protocol.UserSessionsReportEncoder()
                    .wrapAndApplyHeader(report, 0, new io.radiusward.protocol.MessageHeaderEncoder())
                    .correlationId(correlation);
            e.sessionsCount(0);
            queries.deliver(report, 0, io.radiusward.protocol.MessageHeaderEncoder.ENCODED_LENGTH + e.encodedLength());
        });
    }

    private RadiusPacket verified(byte[] answer, byte[] request) {
        RadiusPacket p = new RadiusPacket();
        p.wrap(new UnsafeBuffer(answer), 0, answer.length);
        assertThat(authenticator.verifyResponse(p, new UnsafeBuffer(request), 4, HOME_SECRET, true))
                .as("signed with the home server's secret")
                .isTrue();
        return p;
    }

    private static byte[] attribute(RadiusPacket p, int type) {
        int at = p.findAttribute(type);
        if (at < 0) {
            return null;
        }
        int length = p.buffer().getByte(at + 1) & 0xFF;
        byte[] value = new byte[length - 2];
        p.buffer().getBytes(at + 2, value);
        return value;
    }

    @Test
    void theNasAckGoesBackToTheHomeServerWithItsProxyState() throws Exception {
        start("127.0.0.1");
        byte[] request = request(5, HOME_SECRET);
        send(request);
        List<byte[]> atNas = new ArrayList<>();
        byte[] answer = answer(DynamicAuthorization.COA_ACK, atNas);

        assertThat(atNas).hasSize(1);
        RadiusPacket forwarded = new RadiusPacket();
        forwarded.wrap(new UnsafeBuffer(atNas.get(0)), 0, atNas.get(0).length);
        assertThat(authenticator.verifyAccountingRequest(forwarded, NAS_SECRET))
                .as("signed for the NAS")
                .isTrue();
        assertThat(forwarded.findAttribute(PROXY_STATE))
                .as("the home server's Proxy-State stays here")
                .isNegative();
        assertThat(forwarded.findAttribute(CALLING_STATION_ID)).isNotNegative();

        assertThat(answer).isNotNull();
        RadiusPacket p = verified(answer, request);
        assertThat(p.code()).isEqualTo(DynamicAuthorization.COA_ACK);
        assertThat(p.identifier()).isEqualTo(5);
        assertThat(attribute(p, PROXY_STATE)).containsExactly(9, 9);
        assertThat(relay.get(CoaRelay.Counter.ACK)).isEqualTo(1);
    }

    @Test
    void aNakFromTheNasIsRelayedAndARetransmissionGetsItAgain() throws Exception {
        start("127.0.0.1");
        byte[] request = request(6, HOME_SECRET);
        send(request);
        byte[] first = answer(DynamicAuthorization.COA_NAK, new ArrayList<>());
        assertThat(verified(first, request).code()).isEqualTo(DynamicAuthorization.COA_NAK);

        send(request);
        List<byte[]> atNas = new ArrayList<>();
        byte[] again = answer(DynamicAuthorization.COA_ACK, atNas);
        assertThat(again).as("the same answer").isEqualTo(first);
        assertThat(atNas).as("not sent to the NAS again").isEmpty();
        assertThat(relay.get(CoaRelay.Counter.NAK)).isEqualTo(1);
        assertThat(relay.get(CoaRelay.Counter.DUPLICATE)).isEqualTo(1);
    }

    @Test
    void noNasForTheRequestIsANakWithSessionContextNotFound() throws Exception {
        start("127.0.0.1");
        byte[] request = PacketBuilder.request(DynamicAuthorization.DISCONNECT_REQUEST, 7)
                .secret(HOME_SECRET)
                .attribute(USER_NAME, USER)
                .ipv4(NAS_IP_ADDRESS, "10.9.9.9")
                .build();
        send(request);
        RadiusPacket p = verified(answer(0, new ArrayList<>()), request);
        assertThat(p.code()).isEqualTo(DynamicAuthorization.DISCONNECT_NAK);
        assertThat(attribute(p, ERROR_CAUSE)).containsExactly(0, 0, 1, (byte) 247); // 503
        assertThat(relay.get(CoaRelay.Counter.NO_SESSION)).isEqualTo(1);
    }

    @Test
    void aNasThatDoesNotAnswerIsANakWithResourcesUnavailable() throws Exception {
        start("127.0.0.1");
        byte[] request = request(8, HOME_SECRET);
        send(request);
        List<byte[]> atNas = new ArrayList<>();
        RadiusPacket p = verified(answer(0, atNas), request);
        assertThat(p.code()).isEqualTo(DynamicAuthorization.COA_NAK);
        assertThat(attribute(p, ERROR_CAUSE)).containsExactly(0, 0, 1, (byte) 250); // 506
        assertThat(atNas).as("sent, then once more").hasSize(2);
        assertThat(relay.get(CoaRelay.Counter.NO_ANSWER)).isEqualTo(1);
    }

    /**
     * A home server acts on the users of its realms only: not on a local user, not on another realm's, and not on
     * whoever is behind a NAS it names without a user. Nothing reaches the NAS, and the cluster is not asked.
     */
    @Test
    void aHomeServerReachesOnlyTheUsersOfItsRealms() throws Exception {
        start("127.0.0.1");
        List<byte[]> atNas = new ArrayList<>();

        byte[] local = request(20, HOME_SECRET, "nemo"); // decided here, not by any home server
        send(local);
        RadiusPacket p = verified(answer(DynamicAuthorization.COA_ACK, atNas), local);
        assertThat(p.code()).isEqualTo(DynamicAuthorization.COA_NAK);
        assertThat(attribute(p, ERROR_CAUSE)).containsExactly(0, 0, 1, (byte) 245); // 501

        byte[] others = request(21, HOME_SECRET, "zoe@other.example"); // the realm of home server o
        send(others);
        p = verified(answer(DynamicAuthorization.COA_ACK, atNas), others);
        assertThat(p.code()).isEqualTo(DynamicAuthorization.COA_NAK);
        assertThat(attribute(p, ERROR_CAUSE)).containsExactly(0, 0, 1, (byte) 245);
        assertThat(attribute(p, PROXY_STATE))
                .as("its Proxy-State, as in every answer")
                .containsExactly(9, 9);

        byte[] nobody = request(22, HOME_SECRET, null); // a NAS named, no user
        send(nobody);
        p = verified(answer(DynamicAuthorization.COA_ACK, atNas), nobody);
        assertThat(p.code()).isEqualTo(DynamicAuthorization.COA_NAK);
        assertThat(attribute(p, ERROR_CAUSE)).containsExactly(0, 0, 1, (byte) 146); // 402

        assertThat(atNas).as("nothing was sent to the NAS").isEmpty();
        assertThat(relay.get(CoaRelay.Counter.NOT_ITS_USER)).isEqualTo(2);
        assertThat(relay.get(CoaRelay.Counter.NO_USER)).isEqualTo(1);

        byte[] found = request(24, HOME_SECRET, "kim@roam.example"); // a realm whose home servers DNS names
        send(found);
        p = verified(answer(DynamicAuthorization.COA_ACK, atNas), found);
        assertThat(p.code()).as("no configured home server serves it").isEqualTo(DynamicAuthorization.COA_NAK);
        assertThat(attribute(p, ERROR_CAUSE)).containsExactly(0, 0, 1, (byte) 245);
        assertThat(atNas).isEmpty();
        assertThat(relay.get(CoaRelay.Counter.NOT_ITS_USER)).isEqualTo(3);

        byte[] anyOther = request(25, HOME_SECRET, "lee@elsewhere.example"); // realm *: its pool
        send(anyOther);
        assertThat(verified(answer(DynamicAuthorization.COA_ACK, atNas), anyOther)
                        .code())
                .as("the realm for every other name is proxied to its pool")
                .isEqualTo(DynamicAuthorization.COA_ACK);
        assertThat(atNas).hasSize(1);
        atNas.clear();

        byte[] own = request(23, HOME_SECRET, "ERIN@Partner.Example"); // its realm, in any case
        send(own);
        assertThat(verified(answer(DynamicAuthorization.COA_ACK, atNas), own).code())
                .isEqualTo(DynamicAuthorization.COA_ACK);
        assertThat(atNas).hasSize(1);
    }

    @Test
    void requestsThatAreNotProvenAreIgnored() throws Exception {
        start("127.0.0.1");
        send(request(1, "another-secret".getBytes(StandardCharsets.US_ASCII)));
        byte[] forged = request(2, HOME_SECRET);
        forged[forged.length - 1] ^= 1; // the Message-Authenticator, the last attribute
        send(forged);
        send(PacketBuilder.accessRequest(3).secret(HOME_SECRET).build());
        send(new byte[] {1, 2, 3});
        assertThat(answer(DynamicAuthorization.COA_ACK, new ArrayList<>())).isNull();
        assertThat(relay.get(CoaRelay.Counter.BAD_AUTHENTICATOR)).isEqualTo(2);
        assertThat(relay.get(CoaRelay.Counter.MALFORMED)).isEqualTo(2);
        assertThat(relay.get(CoaRelay.Counter.RECEIVED)).isEqualTo(4);
    }

    @Test
    void onlyAHomeServerAllowedToSendCoaIsHeard() throws Exception {
        start("127.0.0.9");
        send(request(1, HOME_SECRET));
        assertThat(answer(DynamicAuthorization.COA_ACK, new ArrayList<>())).isNull();
        assertThat(relay.get(CoaRelay.Counter.UNKNOWN_SENDER)).isEqualTo(1);
    }
}

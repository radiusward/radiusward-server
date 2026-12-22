/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.client.CoaListener;
import io.radiusward.client.PacketBuilder;
import io.radiusward.client.ReceivedPacket;
import io.radiusward.common.config.Config;
import io.radiusward.common.management.Health;
import io.radiusward.common.management.ManagementServer;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.server.AuthConfig;
import io.radiusward.server.CoaConfig;
import io.radiusward.server.DtlsClient;
import io.radiusward.server.DynamicAuthorization;
import io.radiusward.server.RadiusServer;
import io.radiusward.server.RadsecClient;
import io.radiusward.server.RadsecConfig;
import io.radiusward.tools.admin.AdminMain;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * CoA and Disconnect (RFC 5176, ADR 0036) with 3 members: sessions found in the replicated state by user or by
 * Acct-Session-Id, requests to a fake NAS over UDP — through the RADIUS server's HTTP API and {@code admin} — and to a NAS
 * on its RadSec connection.
 */
@Epic("Authentication")
@Feature("CoA and Disconnect")
@Link(
        name = "ADR 0036",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0036-coa-and-session-identity.md")
@Link(name = "ADR 0043", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0043-coa-relay.md")
class CoaIT {

    static final String TOKEN = "coa-token-0123456789";
    static final byte[] UDP_SECRET = LocalCluster.SECRET.getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path dir;

    private LocalCluster cluster;
    private ManagementServer management;
    private CoaListener coaNas; // the NAS entry's CoA port: acknowledges every request
    private final FakeNas nas = new FakeNas();

    @AfterEach
    void close() throws Exception {
        nas.close();
        if (management != null) {
            management.close();
        }
        if (coaNas != null) {
            coaNas.close();
        }
        if (cluster != null) {
            cluster.close();
        }
    }

    private RadiusServer start(RadsecConfig radsec) throws Exception {
        return start(radsec, Map.of());
    }

    /** @param proxy {@code proxy.*}, {@code home.*}, ... settings: proxying, with authentication from an empty store */
    private RadiusServer start(RadsecConfig radsec, Map<String, String> proxy) throws Exception {
        return start(radsec, proxy, LocalCluster.registry());
    }

    private RadiusServer start(
            RadsecConfig radsec, Map<String, String> proxy, io.radiusward.server.NasRegistry registry)
            throws Exception {
        coaNas = CoaListener.bind(0, UDP_SECRET);
        int nasPort = coaNas.port();
        cluster = LocalCluster.builder(dir.resolve("cluster").toFile())
                .members(3)
                .radiusServers(0)
                .purge(new io.radiusward.cluster.node.LogPurgeConfig(true, false, 128 << 20, Duration.ofSeconds(1)))
                .start();
        CoaConfig coa = CoaConfig.from(Config.of(Map.of(
                "coa.enabled",
                "true",
                "coa.timeout",
                "300ms",
                "coa.retries",
                "1",
                "coa.api.token",
                TOKEN,
                "nas." + LocalCluster.NAS_NAME + ".coa.port",
                Integer.toString(nasPort))));
        RadiusServer radiusServer;
        if (proxy.isEmpty()) {
            radiusServer =
                    cluster.startServer(1, Ports.freePort(), registry, AuthConfig.DISABLED, d -> null, radsec, coa);
        } else {
            Map<String, String> settings = new java.util.HashMap<>(proxy);
            settings.put("auth.stores", "local");
            settings.put("auth.store.local.type", "file");
            settings.put(
                    "auth.store.local.path",
                    java.nio.file.Files.writeString(dir.resolve("users"), "").toString());
            settings.put("auth.plugins.dir", dir.resolve("plugins").toString());
            Config config = Config.of(settings);
            AuthConfig auth = new AuthConfig(true, 0, 1, 64, 1024, Duration.ofSeconds(10));
            radiusServer = cluster.startServer(
                    1,
                    Ports.freePort(),
                    LocalCluster.registry(),
                    auth,
                    RadiusServer.storeHandler(config, auth),
                    radsec,
                    coa,
                    io.radiusward.server.ProxyConfig.from(config));
        }
        cluster.awaitLeader();
        cluster.awaitServersConnected();
        nas.ack(radiusServer.radiusPort(), SessionIdentityIT.start(99, "warm-up", "nobody", "aa-bb-cc-00-00-99"));
        try (io.radiusward.tools.admin.AdminClient admin = cluster.admin()) {
            Await.until(
                    Duration.ofSeconds(20),
                    "state version 7",
                    () -> admin.state().activeVersion() >= 7);
        }
        management = ManagementServer.start(
                        "127.0.0.1", 0, () -> Health.up("ok"), () -> Health.up("ok"), () -> "{}", radiusServer::metrics)
                .handle("/coa/", radiusServer.coaApi());
        return radiusServer;
    }

    /** What the NAS received over UDP, in order. */
    private List<byte[]> requests() {
        return coaNas.received().stream().map(ReceivedPacket::bytes).toList();
    }

    static byte[] ack(byte[] request, byte[] secret) {
        return PacketBuilder.reply(request[0] + 1, request).secret(secret).build();
    }

    private HttpResponse<String> post(String path, String body, String token) throws Exception {
        return HttpClient.newHttpClient()
                .send(
                        HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + management.port() + path))
                                .header("Authorization", "Bearer " + token)
                                .POST(HttpRequest.BodyPublishers.ofString(body))
                                .build(),
                        HttpResponse.BodyHandlers.ofString());
    }

    static String attribute(byte[] packet, int type) {
        RadiusPacket p = new RadiusPacket();
        p.wrap(new UnsafeBuffer(packet), 0, packet.length);
        int at = p.findAttribute(type);
        return at < 0 ? null : new String(packet, at + 2, (packet[at + 1] & 0xFF) - 2, StandardCharsets.ISO_8859_1);
    }

    @Test
    void disconnectAndChangeThroughTheApiAndAdmin() throws Exception {
        RadiusServer radiusServer = start(RadsecConfig.DISABLED);
        int port = radiusServer.radiusPort();
        nas.ack(port, SessionIdentityIT.start(1, "s-alice-1", "alice", "aa-bb-cc-00-00-01"));
        nas.ack(port, SessionIdentityIT.start(2, "s-alice-2", "alice", "aa-bb-cc-00-00-02"));
        nas.ack(port, SessionIdentityIT.start(3, "s-bob", "bob", "aa-bb-cc-00-00-03"));

        assertThat(post("/coa/disconnect?user=alice", "", "wrong-token").statusCode())
                .isEqualTo(401);

        HttpResponse<String> disconnect = post("/coa/disconnect?user=alice", "", TOKEN);
        assertThat(disconnect.statusCode()).isEqualTo(200);
        assertThat(disconnect.body())
                .contains("\"session\":\"s-alice-1\"")
                .contains("\"session\":\"s-alice-2\"")
                .doesNotContain("s-bob")
                .contains("\"result\":\"ack\"")
                .doesNotContain("timeout");
        assertThat(requests()).hasSize(2).allSatisfy(r -> {
            assertThat(r[0]).isEqualTo((byte) 40);
            assertThat(attribute(r, 1)).isEqualTo("alice");
            assertThat(attribute(r, 4))
                    .as("NAS-IP-Address added from the entry")
                    .isNotNull();
            assertThat(attribute(r, 80)).as("Message-Authenticator").isNotNull();
        });

        coaNas.clear();
        HttpResponse<String> change = post("/coa/update?user=alice", "Session-Timeout = 600", TOKEN);
        assertThat(change.body()).contains("\"result\":\"ack\"");
        assertThat(requests()).hasSize(2).allSatisfy(r -> {
            assertThat(r[0]).isEqualTo((byte) 43);
            assertThat(attribute(r, 27)).as("Session-Timeout").isNotNull();
        });

        coaNas.clear();
        assertThat(post("/coa/disconnect?nas=local&session=s-bob", "", TOKEN).body())
                .contains("\"user\":\"bob\"")
                .contains("\"result\":\"ack\"");
        assertThat(post("/coa/disconnect?user=nobody-at-all", "", TOKEN).body()).isEqualTo("{\"sessions\":[]}");
        assertThat(post("/coa/update?user=alice", "No-Such-Attribute = 1", TOKEN)
                        .statusCode())
                .isEqualTo(400);

        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int exit = AdminMain.run(
                new String[] {
                    "disconnect", "--server", "http://127.0.0.1:" + management.port(), "--token", TOKEN, "--user", "bob"
                },
                new PrintStream(out),
                new PrintStream(new ByteArrayOutputStream()));
        assertThat(exit).as(out.toString()).isZero();
        assertThat(out.toString()).contains("\"result\":\"ack\"");
        assertThat(radiusServer.metrics())
                .contains("radiusward_server_coa_requests_total{server=\"1\",result=\"ack\"} 6");
    }

    /** An Accounting-Request Start from the AP with {@code ap} (its MAC in Called-Station-Id) behind the NAS entry. */
    static byte[] apStart(int id, String sessionId, String user, String ap) {
        return PacketBuilder.accountingRequest(id)
                .uint32(40, 1)
                .attribute(44, sessionId)
                .attribute(1, user)
                .attribute(30, ap + ":Harbour-Guest")
                .ipv4(4, "127.0.0.1") // NAS-IP-Address: how a session behind a device is matched to its entry
                .attribute(31, "aa-bb-cc-00-00-" + String.format("%02x", id))
                .uint32(55, AccountingRequest.EVENT_TIMESTAMP)
                .secret(SessionIdentityIT.SECRET)
                .build();
    }

    /** The cluster's key of a session of the AP {@code ap}, as the servers compute it and the sinks store it. */
    static String sessionKey(String ap, String sessionId) {
        byte[] device = ap.replace("-", "").toLowerCase(java.util.Locale.ROOT).getBytes(StandardCharsets.US_ASCII);
        byte[] id = sessionId.getBytes(StandardCharsets.UTF_8);
        io.radiusward.server.EventKeys keys = new io.radiusward.server.EventKeys();
        keys.compute(
                LocalCluster.NAS_ID,
                new UnsafeBuffer(device),
                device.length,
                1,
                0,
                0,
                0,
                0,
                0,
                new UnsafeBuffer(id),
                0,
                id.length);
        return new java.util.UUID(keys.sessionHi(), keys.sessionLo()).toString();
    }

    @Test
    void oneSessionBehindAnEntryThatTellsDevicesApartIsReachedByItsKey() throws Exception { // ADR 0036, amended
        RadiusServer radiusServer = start(
                RadsecConfig.DISABLED,
                Map.of(),
                LocalCluster.registry(io.radiusward.server.NasClient.Identity.CALLED_STATION_ID));
        int port = radiusServer.radiusPort();
        nas.ack(port, apStart(11, "s-1", "dora", "a4-83-e7-00-11-22"));
        nas.ack(port, apStart(12, "s-1", "eli", "f0-9f-c2-41-7a-03")); // the same Acct-Session-Id on another AP
        coaNas.clear();

        assertThat(post("/coa/disconnect?nas=local&session=s-1", "", TOKEN).statusCode())
                .as("by NAS entry and Acct-Session-Id: two APs could have it, so refused")
                .isEqualTo(400);
        HttpResponse<String> one =
                post("/coa/disconnect?session-key=" + sessionKey("a4-83-e7-00-11-22", "s-1"), "", TOKEN);
        assertThat(one.statusCode()).as(one.body()).isEqualTo(200);
        assertThat(one.body())
                .contains("\"user\":\"dora\"")
                .contains("\"result\":\"ack\"")
                .doesNotContain("eli");
        assertThat(requests())
                .as("one Disconnect-Request, to dora's session only")
                .hasSize(1)
                .allSatisfy(r -> {
                    assertThat(r[0]).isEqualTo((byte) 40);
                    assertThat(attribute(r, 1)).isEqualTo("dora");
                });

        coaNas.clear();
        HttpResponse<String> change = post(
                "/coa/update?session-key=" + sessionKey("f0-9f-c2-41-7a-03", "s-1"), "Session-Timeout = 600", TOKEN);
        assertThat(change.body()).contains("\"user\":\"eli\"").contains("\"result\":\"ack\"");
        assertThat(requests()).hasSize(1).allSatisfy(r -> {
            assertThat(r[0]).as("CoA-Request").isEqualTo((byte) 43);
            assertThat(attribute(r, 27)).isNotNull();
        });

        assertThat(post("/coa/disconnect?session-key=" + java.util.UUID.randomUUID(), "", TOKEN)
                        .body())
                .as("no such session, or one that ended: none")
                .isEqualTo("{\"sessions\":[]}");
        assertThat(post("/coa/disconnect?session-key=not-a-key", "", TOKEN).statusCode())
                .isEqualTo(400);
        coaNas.clear();
        assertThat(post(
                                "/coa/update?session-key=" + sessionKey("f0-9f-c2-41-7a-03", "s-1"),
                                "No-Such-Attribute = 1",
                                TOKEN)
                        .statusCode())
                .as("a wrong attribute: refused before anything is sent")
                .isEqualTo(400);
        assertThat(requests()).isEmpty();
    }

    /** ADR 0082: a session its NAS no longer has is closed in the cluster; an Interim from the NAS opens it again. */
    @Test
    void anOperatorClosesASessionTheNasNoLongerHas() throws Exception {
        RadiusServer radiusServer = start(
                RadsecConfig.DISABLED,
                Map.of(),
                LocalCluster.registry(io.radiusward.server.NasClient.Identity.CALLED_STATION_ID));
        try (io.radiusward.tools.admin.AdminClient admin = cluster.admin()) {
            Await.until(
                    Duration.ofSeconds(20),
                    "state version 13",
                    () -> admin.state().activeVersion() >= 13);
        }
        int port = radiusServer.radiusPort();
        nas.ack(port, apStart(21, "s-9", "gus", "a4-83-e7-00-11-29"));
        String key = sessionKey("a4-83-e7-00-11-29", "s-9");
        coaNas.clear();

        HttpResponse<String> closed = post("/coa/close?session-key=" + key, "", TOKEN);
        assertThat(closed.statusCode()).as(closed.body()).isEqualTo(200);
        assertThat(closed.body()).isEqualTo("{\"result\":\"closed\"}");
        assertThat(requests())
                .as("the NAS is not asked: it no longer has the session")
                .isEmpty();
        assertThat(post("/coa/disconnect?session-key=" + key, "", TOKEN).body())
                .as("no longer open in the cluster")
                .isEqualTo("{\"sessions\":[]}");
        assertThat(post("/coa/close?session-key=" + key, "", TOKEN).statusCode())
                .as("closed already")
                .isEqualTo(404);
        assertThat(post("/coa/close?session-key=" + key, "", "wrong-token-of-sixteen")
                        .statusCode())
                .isEqualTo(401);

        byte[] interim = PacketBuilder.accountingRequest(22)
                .uint32(40, 3)
                .attribute(44, "s-9")
                .attribute(1, "gus")
                .attribute(30, "a4-83-e7-00-11-29:Harbour-Guest")
                .ipv4(4, "127.0.0.1")
                .attribute(31, "aa-bb-cc-00-00-15")
                .uint32(46, 120)
                // now, as a NAS sends it: an Interim older than the tombstones never brings a session back
                .uint32(55, System.currentTimeMillis() / 1000)
                .secret(SessionIdentityIT.SECRET)
                .build();
        nas.ack(port, interim);
        assertThat(post("/coa/disconnect?session-key=" + key, "", TOKEN).body())
                .as("the NAS had it after all: its Interim opened it again, as after an idle timeout")
                .contains("\"user\":\"gus\"");
    }

    @Test
    void aNasOnRadsecGetsItOnItsConnection() throws Exception {
        TestPki pki = new TestPki(dir, "coa");
        RadiusServer radiusServer = start(RadsecConfig.from(
                Config.of(Map.of(
                        "radsec.enabled",
                        "true",
                        "radsec.port",
                        "0",
                        "radsec.certificate",
                        pki.serverPem.toString(),
                        "radsec.key",
                        pki.serverKey.toString(),
                        "radsec.ca",
                        pki.caPem.toString(),
                        "nas." + LocalCluster.NAS_NAME + ".radsec",
                        "true")),
                "127.0.0.1"));
        byte[] radsec = "radsec".getBytes(StandardCharsets.US_ASCII);
        try (RadsecClient client = new RadsecClient(
                radiusServer.radsecPort(), TestPki.clientContext(pki.client("nas"), pki.ca), "TLSv1.3")) {
            byte[] start = accounting(5, "s-carol", "carol", radsec);
            client.send(start);
            assertThat(client.receive()[0]).isEqualTo((byte) RadiusCode.ACCOUNTING_RESPONSE);

            CompletableFuture<HttpResponse<String>> call = CompletableFuture.supplyAsync(() -> {
                try {
                    return post("/coa/disconnect?user=carol", "", TOKEN);
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            byte[] request = client.receive();
            assertThat(request[0])
                    .as("Disconnect-Request on the RadSec connection")
                    .isEqualTo((byte) 40);
            RadiusPacket p = new RadiusPacket();
            p.wrap(new UnsafeBuffer(request), 0, request.length);
            assertThat(new RadiusAuthenticator().verifyAccountingRequest(p, radsec))
                    .isTrue();
            client.send(ack(request, radsec));
            assertThat(call.join().body()).contains("\"session\":\"s-carol\"").contains("\"result\":\"ack\"");
        }
        assertThat(requests()).as("nothing over UDP").isEmpty();
    }

    @Test
    void aNasOnDtlsGetsItOnItsAssociation() throws Exception {
        TestPki pki = new TestPki(dir, "coa-dtls");
        RadiusServer radiusServer = start(RadsecConfig.from(
                Config.of(Map.of(
                        "radsec.dtls.enabled",
                        "true",
                        "radsec.dtls.port",
                        "0",
                        "radsec.certificate",
                        pki.serverPem.toString(),
                        "radsec.key",
                        pki.serverKey.toString(),
                        "radsec.ca",
                        pki.caPem.toString(),
                        "nas." + LocalCluster.NAS_NAME + ".dtls",
                        "true")),
                "127.0.0.1"));
        byte[] dtls = "radius/dtls".getBytes(StandardCharsets.US_ASCII);
        try (DtlsClient client =
                new DtlsClient(radiusServer.dtlsPort(), TestPki.clientContext(pki.client("nas"), pki.ca, "DTLS"))) {
            byte[] start = accounting(6, "s-dave", "dave", dtls);
            client.send(start);
            assertThat(client.receive()[0]).isEqualTo((byte) RadiusCode.ACCOUNTING_RESPONSE);

            CompletableFuture<HttpResponse<String>> call = CompletableFuture.supplyAsync(() -> {
                try {
                    return post("/coa/disconnect?user=dave", "", TOKEN);
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
            byte[] request = client.receive();
            assertThat(request[0])
                    .as("Disconnect-Request on the DTLS association")
                    .isEqualTo((byte) 40);
            RadiusPacket p = new RadiusPacket();
            p.wrap(new UnsafeBuffer(request), 0, request.length);
            assertThat(new RadiusAuthenticator().verifyAccountingRequest(p, dtls))
                    .as("signed with radius/dtls")
                    .isTrue();
            client.send(ack(request, dtls));
            assertThat(call.join().body()).contains("\"session\":\"s-dave\"").contains("\"result\":\"ack\"");
        }
        assertThat(requests()).as("nothing over UDP").isEmpty();
    }

    /**
     * A home server of a proxied realm disconnects its user through the relay (ADR 0043): the request reaches the NAS
     * signed for it, without the home server's Proxy-State; the ACK comes back with it, signed with the home secret.
     * A retransmission gets the same answer without a second request; an unknown session a NAK with Error-Cause 503;
     * a wrong secret nothing.
     */
    @Test
    void aHomeServerDisconnectsItsUserThroughTheRelay() throws Exception {
        byte[] homeSecret = "home-secret".getBytes(StandardCharsets.US_ASCII);
        RadiusServer radiusServer = start(
                RadsecConfig.DISABLED,
                Map.of(
                        "proxy.enabled", "true",
                        "proxy.coa.port", "0",
                        "home.partner.address", "127.0.0.1:9",
                        "home.partner.secret", "home-secret",
                        "home.partner.coa", "true",
                        "pool.partner.servers", "partner",
                        "realm.partner.name", "partner.example",
                        "realm.partner.pool", "partner"));
        assertThat(radiusServer.coaRelayPort()).isPositive();
        nas.ack(radiusServer.radiusPort(), accounting(7, "s-erin", "erin@partner.example", UDP_SECRET));

        try (DatagramChannel home = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0))) {
            home.socket().setSoTimeout(5_000);
            InetSocketAddress relay = new InetSocketAddress("127.0.0.1", radiusServer.coaRelayPort());
            byte[] request = homeRequest(
                    11, DynamicAuthorization.DISCONNECT_REQUEST, "erin@partner.example", "s-erin", homeSecret);
            home.send(ByteBuffer.wrap(request), relay);
            byte[] answer = receive(home);
            assertThat(answer[0]).as("Disconnect-ACK").isEqualTo((byte) DynamicAuthorization.DISCONNECT_ACK);
            RadiusPacket a = new RadiusPacket();
            a.wrap(new UnsafeBuffer(answer), 0, answer.length);
            assertThat(new RadiusAuthenticator().verifyResponse(a, new UnsafeBuffer(request), 4, homeSecret))
                    .isTrue();
            assertThat(attribute(answer, 33))
                    .as("the home server's Proxy-State")
                    .isEqualTo("home-state");
            assertThat(requests()).hasSize(1);
            byte[] atNas = requests().get(0);
            assertThat(attribute(atNas, 1)).isEqualTo("erin@partner.example");
            assertThat(attribute(atNas, 44)).isEqualTo("s-erin");
            assertThat(attribute(atNas, 33))
                    .as("no Proxy-State of the home server at the NAS")
                    .isNull();

            home.send(ByteBuffer.wrap(request), relay); // retransmitted
            assertThat(receive(home)).isEqualTo(answer);
            assertThat(requests()).as("not sent to the NAS again").hasSize(1);

            byte[] unknown =
                    homeRequest(12, DynamicAuthorization.COA_REQUEST, "nobody@partner.example", "s-none", homeSecret);
            home.send(ByteBuffer.wrap(unknown), relay);
            byte[] nak = receive(home);
            assertThat(nak[0]).isEqualTo((byte) DynamicAuthorization.COA_NAK);
            RadiusPacket n = new RadiusPacket();
            n.wrap(new UnsafeBuffer(nak), 0, nak.length);
            int cause = n.findAttribute(101);
            assertThat(new UnsafeBuffer(nak).getInt(cause + 2, java.nio.ByteOrder.BIG_ENDIAN))
                    .as("Session Context Not Found")
                    .isEqualTo(503);

            home.send(
                    ByteBuffer.wrap(homeRequest(
                            13,
                            DynamicAuthorization.DISCONNECT_REQUEST,
                            "erin@partner.example",
                            "s-erin",
                            "wrong".getBytes(StandardCharsets.US_ASCII))),
                    relay);
            Await.until(
                    Duration.ofSeconds(5),
                    "the forged request counted",
                    () -> radiusServer
                            .metrics()
                            .contains(
                                    "radiusward_server_coa_relay_total{server=\"1\",result=\"bad_authenticator\"} 1"));
        }
        assertThat(radiusServer.metrics())
                .contains("radiusward_server_coa_relay_total{server=\"1\",result=\"ack\"} 1")
                .contains("radiusward_server_coa_relay_total{server=\"1\",result=\"duplicate\"} 1")
                .contains("radiusward_server_coa_relay_total{server=\"1\",result=\"no_session\"} 1");
    }

    /** A CoA or Disconnect-Request from a home server: user, session, its Proxy-State, Message-Authenticator. */
    static byte[] homeRequest(int id, int code, String user, String sessionId, byte[] secret) {
        return PacketBuilder.request(code, id)
                .attribute(1, user)
                .attribute(44, sessionId)
                .attribute(33, "home-state")
                .messageAuthenticator()
                .secret(secret)
                .build();
    }

    private static byte[] receive(DatagramChannel channel) throws Exception {
        ByteBuffer in = ByteBuffer.allocate(4096);
        long deadline = System.nanoTime() + 5_000_000_000L;
        channel.configureBlocking(false);
        while (System.nanoTime() < deadline) {
            if (channel.receive(in) != null) {
                return Arrays.copyOf(in.array(), in.position());
            }
            Thread.sleep(10);
        }
        throw new AssertionError("no answer from the relay");
    }

    static byte[] accounting(int id, String sessionId, String user, byte[] secret) {
        return PacketBuilder.accountingRequest(id)
                .uint32(40, 1)
                .attribute(44, sessionId)
                .attribute(1, user)
                .uint32(55, AccountingRequest.EVENT_TIMESTAMP)
                .secret(secret)
                .build();
    }
}

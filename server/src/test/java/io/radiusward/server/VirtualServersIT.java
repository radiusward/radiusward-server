/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusCode;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Virtual servers on ports of their own (ADR 0074, V1): logins decided with each one's NAS entries, and the API. */
class VirtualServersIT {

    private static final String TOKEN = "a-config-token-of-16";

    @TempDir
    Path dir;

    /** A reply and the port it came from, or {@code null} when none came. */
    private record Reply(byte[] packet, int fromPort) {}

    private static Reply exchange(byte[] request, int port) throws Exception {
        InetAddress loopback = InetAddress.getByName("127.0.0.1");
        try (DatagramSocket nas = new DatagramSocket(new InetSocketAddress(loopback, 0))) {
            nas.setSoTimeout(1_500);
            nas.send(new DatagramPacket(request, request.length, loopback, port));
            byte[] in = new byte[4096];
            DatagramPacket p = new DatagramPacket(in, in.length);
            try {
                nas.receive(p);
            } catch (SocketTimeoutException e) {
                return null;
            }
            return new Reply(Arrays.copyOf(in, p.getLength()), p.getPort());
        }
    }

    @Test
    void eachVirtualServerDecidesWithItsOwnNasEntriesOnItsOwnPorts() throws Exception {
        Path users = Files.writeString(dir.resolve("users"), "nemo    Cleartext-Password := \"arctangent\"\n");
        String secret = new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII);
        Map<String, String> settings = new HashMap<>(Map.of(
                "auth.stores", "local",
                "auth.store.local.type", "file",
                "auth.store.local.path", users.toString(),
                "auth.plugins.dir", dir.resolve("no-plugins").toString(),
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.auth.port", "0",
                "virtual-server.marina.accounting.port", "0",
                "virtual-server.marina.auth.port", "0"));
        settings.putAll(Map.of(
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", secret,
                "nas.hotel.address", "127.0.0.1",
                "nas.hotel.secret", "another-secret",
                "nas.hotel.virtual-server", "harbour",
                "nas.pier.address", "192.0.2.9",
                "nas.pier.secret", secret,
                "nas.pier.virtual-server", "marina"));
        Config config = Config.of(settings);
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        ServerConfig server =
                UdpAgentTest.config(Duration.ZERO, 1024, dir.resolve("aeron").toString());
        try (RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(config, auth))
                .virtualServers(VirtualServers.from(config, server.listenHost(), server.listenPort(), 0))
                .start()) {
            int defaultPort = radius.authPort("default");
            int harbourPort = radius.authPort("harbour");
            int marinaPort = radius.authPort("marina");
            assertThat(defaultPort).isEqualTo(radius.authPort());
            assertThat(java.util.Set.of(defaultPort, harbourPort, marinaPort)).hasSize(3);

            byte[] withDefaultsSecret = AuthAgentTest.accessRequest(1, "arctangent", true, false);
            Reply onDefault = exchange(withDefaultsSecret, defaultPort);
            AuthAgentTest.assertSignedReplyTo(onDefault.packet(), withDefaultsSecret, RadiusCode.ACCESS_ACCEPT);

            byte[] withHarboursSecret = AuthAgentTest.accessRequest(
                    2, "arctangent", true, false, "another-secret".getBytes(StandardCharsets.US_ASCII));
            Reply onHarbour = exchange(withHarboursSecret, harbourPort);
            AuthAgentTest.assertSignedReplyTo(
                    onHarbour.packet(),
                    withHarboursSecret,
                    RadiusCode.ACCESS_ACCEPT,
                    "another-secret".getBytes(StandardCharsets.US_ASCII));
            assertThat(onHarbour.fromPort())
                    .as("the reply leaves from harbour's socket")
                    .isEqualTo(harbourPort);

            assertThat(exchange(withDefaultsSecret, harbourPort))
                    .as("on harbour's port the address is harbour's entry, with its own secret")
                    .isNull();
            assertThat(exchange(withHarboursSecret, defaultPort))
                    .as("and the other way round")
                    .isNull();
            assertThat(exchange(AuthAgentTest.accessRequest(3, "arctangent", true, false), marinaPort))
                    .as("marina has no entry for this address")
                    .isNull();

            VirtualServerStats counters = radius.virtualServerStats();
            assertThat(counters.access(1)).isEqualTo(2);
            assertThat(counters.unknownNas(2)).isEqualTo(1);
            assertThat(radius.stateJson())
                    .contains("\"virtualServers\":{\"default\":")
                    .contains("\"harbour\":{\"source\":\"file\"")
                    .contains("\"port\":" + harbourPort);
            assertThat(radius.metrics())
                    .contains("radiusward_server_virtual_server_requests_total{server=\"1\",virtual_server=\"harbour\","
                            + "socket=\"auth\"} 2")
                    .contains("radiusward_server_virtual_server_unknown_nas_total{server=\"1\",virtual_server="
                            + "\"marina\"} 1");

            HttpServer http = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            http.createContext("/virtual-servers", new VirtualServersApi(TOKEN, radius));
            http.start();
            try (HttpClient client = HttpClient.newHttpClient()) {
                String base = "http://127.0.0.1:" + http.getAddress().getPort() + "/virtual-servers";
                assertThat(get(client, base, null).statusCode()).isEqualTo(401);
                HttpResponse<String> list = get(client, base, TOKEN);
                assertThat(list.statusCode()).isEqualTo(200);
                assertThat(list.body())
                        .startsWith("{\"virtualServers\":[{\"name\":\"default\"")
                        .contains("{\"name\":\"harbour\",\"source\":\"file\"")
                        .contains("{\"socket\":\"auth\",\"transport\":\"udp\",\"port\":" + harbourPort
                                + ",\"state\":\"listening\",\"requests\":2}")
                        .contains("\"nas\":[{\"name\":\"hotel\"}]")
                        .doesNotContain("another-secret");
                HttpResponse<String> one = get(client, base + "/marina", TOKEN);
                assertThat(one.body()).startsWith("{\"name\":\"marina\"").contains("\"nas\":[{\"name\":\"pier\"}]");
                assertThat(get(client, base + "/nope", TOKEN).statusCode()).isEqualTo(404);
                HttpResponse<String> post = client.send(
                        HttpRequest.newBuilder(URI.create(base))
                                .header("Authorization", "Bearer " + TOKEN)
                                .POST(HttpRequest.BodyPublishers.noBody())
                                .build(),
                        HttpResponse.BodyHandlers.ofString());
                assertThat(post.statusCode()).as("read-only in V1").isEqualTo(405);
            } finally {
                http.stop(0);
            }

            Map<String, String> moved = new HashMap<>(settings);
            moved.put("virtual-server.marina.auth.port", "21899");
            assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> radius.reload(Config.of(moved))))
                    .as("ports change with a restart only")
                    .hasMessageContaining("change with a restart only");
            moved.put("virtual-server.marina.auth.port", "0");
            moved.put("nas.pier.address", "127.0.0.1");
            radius.reload(Config.of(moved));
            byte[] afterReload = AuthAgentTest.accessRequest(4, "arctangent", true, false);
            AuthAgentTest.assertSignedReplyTo(
                    exchange(afterReload, marinaPort).packet(), afterReload, RadiusCode.ACCESS_ACCEPT);
        }
    }

    private static HttpResponse<String> get(HttpClient client, String url, String token) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url)).GET();
        if (token != null) {
            b.header("Authorization", "Bearer " + token);
        }
        return client.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }
}

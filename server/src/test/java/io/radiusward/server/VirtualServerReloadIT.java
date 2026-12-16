/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.radiusward.auth.IdentityStore;
import io.radiusward.auth.IdentityStoreProvider;
import io.radiusward.auth.UserRecord;
import io.radiusward.client.RadiusClient;
import io.radiusward.client.Response;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.Await;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Reloads of virtual servers that already run with a feature on (ADR 0074, V5a): what the review of 2026-12-16 found
 * broken after a reload, each with a test of its own.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
class VirtualServerReloadIT {

    private static final String SECRET = new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII);

    @TempDir
    Path dir;

    /** Identity stores of type {@code counted}: how many were opened and closed. */
    private final AtomicInteger opened = new AtomicInteger();

    private final AtomicInteger closed = new AtomicInteger();

    private final AuthPlugins plugins = AuthPlugins.stores(IdentityStoreProvider.of("counted", context -> {
        opened.incrementAndGet();
        return new IdentityStore() {
            @Override
            public Optional<UserRecord> lookup(String userName) {
                return Optional.empty();
            }

            @Override
            public void close() {
                closed.incrementAndGet();
            }
        };
    }));

    private Map<String, String> base() throws Exception {
        Path users = Files.writeString(dir.resolve("users"), "nemo    Cleartext-Password := \"arctangent\"\n");
        return new HashMap<>(Map.ofEntries(
                Map.entry("server.id", "1"),
                Map.entry("server.listen.host", "127.0.0.1"),
                Map.entry("server.listen.port", "0"),
                Map.entry("server.aeron.dir", dir.resolve("aeron").toString()),
                Map.entry("cluster.members", "localhost"),
                Map.entry("cluster.base.port", Integer.toString(io.radiusward.testing.Ports.freePortBase(1))),
                Map.entry("server.auth.enabled", "true"),
                Map.entry("server.auth.port", "0"),
                Map.entry("auth.stores", "local"),
                Map.entry("auth.store.local.type", "file"),
                Map.entry("auth.store.local.path", users.toString()),
                Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                Map.entry("auth.reject.delay", "0s"),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", SECRET),
                Map.entry("virtual-server.harbour.accounting.port", "0"),
                Map.entry("virtual-server.harbour.auth.port", "0")));
    }

    private RadiusServer start(Map<String, String> settings) {
        Config config = Config.of(settings);
        return RadiusServer.fromConfig(config, NasRegistry.from(config), plugins);
    }

    private static int pap(int port, String secret) {
        try (RadiusClient client = RadiusClient.udp("127.0.0.1", port, secret)
                .timeout(Duration.ofMillis(800))
                .retries(0)) {
            return client.pap("nemo", "arctangent").map(Response::code).orElse(-1);
        }
    }

    @Test
    void aVirtualServerAddedWhileAnotherHasItsOwnProxyAnswersAndStateRenders() throws Exception {
        Map<String, String> settings = base();
        settings.put("virtual-server.harbour.proxy.enabled", "false"); // own proxy settings: the proxy table is sized
        try (RadiusServer radius = start(settings)) {
            settings.putAll(Map.of(
                    "virtual-server.marina.accounting.port", "0",
                    "virtual-server.marina.auth.port", "0",
                    "nas.pier.address", "127.0.0.1",
                    "nas.pier.secret", "pier-secret",
                    "nas.pier.virtual-server", "marina"));
            radius.reload(Config.of(settings));
            Await.until(Duration.ofSeconds(5), "marina listening", () -> radius.authPort("marina") > 0);
            assertThat(pap(radius.authPort("marina"), "pier-secret")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(radius.stateJson())
                    .as("renders: marina's proxy is default's, none here")
                    .contains("\"marina\":{\"source\":\"file\"");
        }
    }

    @Test
    void aPortThatCannotBeBoundIsRetriedInItsSlotAndForgottenOnceItBinds() throws Exception {
        Map<String, String> settings = base();
        try (RadiusServer radius = start(settings);
                DatagramSocket squatter = new DatagramSocket(new InetSocketAddress("127.0.0.1", 0))) {
            int busy = squatter.getLocalPort();
            int before = radius.authPort("harbour");
            settings.put("virtual-server.harbour.auth.port", Integer.toString(busy));
            radius.reload(Config.of(settings));
            Await.until(
                    Duration.ofSeconds(5),
                    "the bind failed",
                    () -> radius.stateJson().contains("\"failed\""));
            assertThat(radius.authPort("harbour")).as("the old port stays").isEqualTo(before);
            for (int i = 0; i < 5; i++) { // unrelated reloads try again, always in the same slot
                settings.put("nas.local.secret", SECRET + i);
                radius.reload(Config.of(settings));
            }
            Await.until(
                    Duration.ofSeconds(5),
                    "retried",
                    () -> radius.ports("auth").stream()
                                    .filter(p -> p.state() == VirtualServerSockets.State.FAILED)
                                    .count()
                            == 1);
            squatter.close();
            settings.put("nas.local.secret", SECRET);
            radius.reload(Config.of(settings));
            Await.until(Duration.ofSeconds(5), "listening on it now", () -> radius.authPort("harbour") == busy);
            assertThat(radius.stateJson()).doesNotContain("\"failed\"");
        }
    }

    @Test
    void movingBackToThePortStillDrainingListensThereAgain() throws Exception {
        Map<String, String> settings = base();
        try (RadiusServer radius = start(settings)) {
            int first = radius.authPort("harbour");
            settings.put("virtual-server.harbour.auth.port", Integer.toString(io.radiusward.testing.Ports.freePort()));
            radius.reload(Config.of(settings));
            Await.until(Duration.ofSeconds(5), "moved", () -> radius.authPort("harbour") != first);
            int second = radius.authPort("harbour");
            settings.put("virtual-server.harbour.auth.port", Integer.toString(first));
            radius.reload(Config.of(settings));
            Await.until(Duration.ofSeconds(5), "back", () -> radius.authPort("harbour") == first);
            assertThat(radius.stateJson()).doesNotContain("\"failed\"").contains("\"draining\":\"" + second + "\"");
        }
    }

    @Test
    void aReloadThatFailsLateClosesTheStoresItBuilt() throws Exception {
        Map<String, String> settings = base();
        settings.putAll(Map.of(
                "virtual-server.harbour.auth.stores", "own",
                "virtual-server.harbour.auth.store.own.type", "counted"));
        try (RadiusServer radius = start(settings)) {
            assertThat(opened).hasValue(1);
            Map<String, String> broken = new HashMap<>(settings);
            broken.put("auth.store.local.path", dir.resolve("missing").toString()); // default's, built after harbour's
            assertThat(catchThrowable(() -> radius.reload(Config.of(broken)))).isNotNull();
            assertThat(opened).as("harbour's next stores were built").hasValue(2);
            assertThat(closed)
                    .as("and closed again: the reload left nothing behind")
                    .hasValue(1);
        }
    }

    @Test
    void aRemovedVirtualServersOwnStoresAreClosedAfterTheGrace() throws Exception {
        Map<String, String> settings = base();
        settings.putAll(Map.of(
                "virtual-server.harbour.auth.stores", "own",
                "virtual-server.harbour.auth.store.own.type", "counted"));
        try (RadiusServer radius = start(settings)) {
            radius.retireGrace(Duration.ofMillis(100));
            settings.keySet().removeIf(k -> k.startsWith("virtual-server.harbour."));
            radius.reload(Config.of(settings));
            Await.until(Duration.ofSeconds(5), "harbour's store closed", () -> closed.get() == 1);
            assertThat(radius.virtualServers().named("harbour")).isNull();
        }
    }
}

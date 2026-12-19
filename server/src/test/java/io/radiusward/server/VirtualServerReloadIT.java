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
        return Logins.pap(port, secret.getBytes(StandardCharsets.US_ASCII));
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

    /**
     * A reload that fails at any step after stores were built (a virtual server's own policies, a new virtual server's
     * policies once its handler is built, no NAS entry left, default's policies) closes every store it built and
     * changes nothing: the next good reload starts from what ran before.
     */
    @Test
    void aReloadThatFailsAtAnyStepClosesEverythingItBuiltAndChangesNothing() throws Exception {
        Map<String, String> settings = base();
        settings.putAll(Map.of(
                "virtual-server.harbour.auth.stores", "own",
                "virtual-server.harbour.auth.store.own.type", "counted"));
        Map<String, Map<String, String>> failures = new java.util.LinkedHashMap<>();
        failures.put("harbour's own policies", Map.of("virtual-server.harbour.auth.time.zone", "Nowhere/Nothing"));
        failures.put(
                "a new virtual server's policies, its handler built",
                Map.of(
                        "virtual-server.marina.accounting.port", "0",
                        "virtual-server.marina.auth.port", "0",
                        "virtual-server.marina.auth.stores", "guests",
                        "virtual-server.marina.auth.store.guests.type", "counted",
                        "virtual-server.marina.auth.time.zone", "Nowhere/Nothing"));
        failures.put("default's policies", Map.of("auth.time.zone", "Nowhere/Nothing"));
        try (RadiusServer radius = start(settings)) {
            VirtualServers before = radius.virtualServers();
            int nas = radius.registry().clients().size();
            for (Map.Entry<String, Map<String, String>> f : failures.entrySet()) {
                Map<String, String> broken = new HashMap<>(settings);
                broken.putAll(f.getValue());
                assertThat(catchThrowable(() -> radius.reload(Config.of(broken))))
                        .as(f.getKey())
                        .hasMessageContaining("time.zone");
                assertThat(opened.get() - closed.get())
                        .as(f.getKey() + ": only harbour's store in use is still open")
                        .isEqualTo(1);
                assertThat(radius.virtualServers()).as(f.getKey()).isSameAs(before);
            }
            Map<String, String> noNas = new HashMap<>(settings);
            noNas.keySet().removeIf(k -> k.startsWith("nas."));
            assertThat(catchThrowable(() -> radius.reload(Config.of(noNas)))).hasMessageContaining("no NAS configured");
            assertThat(opened.get() - closed.get()).as("no NAS entry left").isEqualTo(1);
            assertThat(radius.registry().clients()).hasSize(nas);

            assertThat(radius.reload(Config.of(settings))).contains("virtual servers with their own stores: 1");
            assertThat(opened.get() - closed.get())
                    .as("a good reload replaces harbour's store: the old one stays open for the grace")
                    .isEqualTo(2);
            assertThat(pap(radius.authPort(), SECRET)).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        }
    }

    /**
     * A start that fails after the virtual servers' own handlers are built and before the threads run (here: a TACACS+
     * rules file that cannot be read) closes those handlers' stores too, not only default's.
     */
    @Test
    void aStartThatFailsHalfwayClosesTheVirtualServersOwnStores() throws Exception {
        Map<String, String> settings = base();
        settings.putAll(Map.of(
                "virtual-server.harbour.auth.stores", "own",
                "virtual-server.harbour.auth.store.own.type", "counted",
                "tacacs.enabled", "true",
                "tacacs.plain.port", "0",
                "nas.local.tacacs.key", "tacacs-key",
                "tacacs.rules", dir.resolve("no-rules").toString()));
        assertThat(catchThrowable(() -> start(settings))).hasMessageContaining("tacacs.rules: cannot read");
        assertThat(opened).as("harbour's store was opened").hasValue(1);
        assertThat(closed).as("and closed again: the start left nothing open").hasValue(1);
    }

    @Test
    void aRemovedVirtualServersOwnStoresAreClosedAfterTheGrace() throws Exception {
        Map<String, String> settings = base();
        settings.putAll(Map.of(
                "virtual-server.harbour.auth.stores", "own",
                "virtual-server.harbour.auth.store.own.type", "counted"));
        try (RadiusServer radius = start(settings)) {
            radius.retireGrace(Duration.ofMillis(100));
            assertThat(radius.ofTheFile("harbour"))
                    .as("its own API token stands for it")
                    .isTrue();
            settings.keySet().removeIf(k -> k.startsWith("virtual-server.harbour."));
            radius.reload(Config.of(settings));
            Await.until(Duration.ofSeconds(5), "harbour's store closed", () -> closed.get() == 1);
            assertThat(radius.virtualServers().named("harbour")).isNull();
            assertThat(radius.ofTheFile("harbour"))
                    .as("removed: its own API token, read at start, reaches nothing any more")
                    .isFalse();
        }
    }

    /**
     * Requests already with the workers when their virtual server is removed are decided with its own stores until
     * the grace ends, as the docs promise; not with default's, under the removed one's name.
     */
    @Test
    void aRemovedVirtualServersQueuedRequestsKeepItsOwnHandlerUntilTheGrace() throws Exception {
        Map<String, String> settings = base();
        settings.putAll(Map.of(
                "virtual-server.harbour.auth.stores", "own",
                "virtual-server.harbour.auth.store.own.type", "counted"));
        try (RadiusServer radius = start(settings)) {
            radius.retireGrace(Duration.ofSeconds(30));
            int harbour = radius.virtualServers().named("harbour").index();
            AccessHandler own = radius.virtualServerHandlers().forVirtualServer(harbour);
            assertThat(own).isNotSameAs(radius.virtualServerHandlers().forVirtualServer(0));
            settings.keySet().removeIf(k -> k.startsWith("virtual-server.harbour."));
            radius.reload(Config.of(settings));
            assertThat(radius.virtualServerHandlers().forVirtualServer(harbour))
                    .as("its index still decides with its own handler while the grace runs")
                    .isSameAs(own);
            assertThat(closed.get()).as("not closed yet").isZero();
        }
    }

    /**
     * A virtual server that gives up its own settings decides with default's from the reload on, and its own stores
     * close once the grace ends (V5f); not before, as requests already with the workers may still use them.
     */
    @Test
    void aVirtualServerGivingUpItsOwnSettingsTurnsToDefaultsAndClosesItsOwnAfterTheGrace() throws Exception {
        Map<String, String> settings = base();
        settings.putAll(Map.of(
                "virtual-server.harbour.auth.stores", "own",
                "virtual-server.harbour.auth.store.own.type", "counted"));
        try (RadiusServer radius = start(settings)) {
            radius.retireGrace(Duration.ofMillis(300));
            int harbour = radius.virtualServers().named("harbour").index();
            AccessHandler defaults = radius.virtualServerHandlers().forVirtualServer(0);
            assertThat(radius.virtualServerHandlers().forVirtualServer(harbour)).isNotSameAs(defaults);
            settings.keySet().removeIf(k -> k.startsWith("virtual-server.harbour.auth.store"));
            radius.reload(Config.of(settings));
            assertThat(radius.virtualServers().named("harbour")).as("kept").isNotNull();
            assertThat(radius.virtualServerHandlers().forVirtualServer(harbour))
                    .as("default's from now on")
                    .isSameAs(defaults);
            assertThat(closed.get())
                    .as("its own still open for requests in flight")
                    .isZero();
            Await.until(Duration.ofSeconds(5), "its own stores closed", () -> closed.get() == 1);
        }
    }

    /**
     * A port another virtual server is still draining cannot be bound: a reload that gives it away is refused with
     * what to close, and accepted once it is closed.
     */
    @Test
    void aPortStillDrainingIsNotGivenToAnotherVirtualServer() throws Exception {
        int first = io.radiusward.testing.Ports.freePort();
        int second = io.radiusward.testing.Ports.freePort();
        Map<String, String> settings = base();
        settings.put("virtual-server.harbour.accounting.port", Integer.toString(first));
        try (RadiusServer radius = start(settings)) {
            settings.put("virtual-server.harbour.accounting.port", Integer.toString(second));
            radius.reload(Config.of(settings));
            Await.until(Duration.ofSeconds(5), "harbour moved", () -> radius.accountingPort("harbour") == second);

            Map<String, String> marina = new HashMap<>(settings);
            marina.put("virtual-server.marina.accounting.port", Integer.toString(first));
            marina.put("virtual-server.marina.auth.port", "0");
            assertThat(catchThrowable(() -> radius.reload(Config.of(marina))))
                    .hasMessageContaining("virtual-server.marina.accounting.port: UDP port " + first
                            + " is still draining for virtual server harbour")
                    .hasMessageContaining("POST /virtual-servers/harbour/ports/" + first + "/close");
            assertThat(radius.virtualServers().named("marina"))
                    .as("nothing reloaded")
                    .isNull();

            assertThat(radius.closePort("harbour", first)).isTrue();
            Await.until(
                    Duration.ofSeconds(5),
                    "harbour's old port closed",
                    () -> radius.ports("accounting").stream().noneMatch(p -> p.port() == first));
            radius.reload(Config.of(marina));
            Await.until(Duration.ofSeconds(5), "marina on it", () -> radius.accountingPort("marina") == first);
        }
    }
}

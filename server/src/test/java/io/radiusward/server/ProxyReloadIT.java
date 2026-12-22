/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.radiusward.client.PacketBuilder;
import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.Await;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Proxy settings changed by a reload (ADR 0078): realms, pools and home servers of {@code default} and of a virtual
 * server's own take effect at once; a proxy whose settings did not change is kept; a request in flight is answered by
 * the proxy it was sent with; a setting that does not build refuses the reload; the CoA relay's listener stays as it
 * started.
 */
@Epic("Proxying")
@Feature("Reloading")
class ProxyReloadIT {

    @TempDir
    Path dir;

    private RadiusServer radius;
    private FakeHomeServer a;
    private FakeHomeServer b;
    private DatagramChannel nas;
    private int identifier;
    private Map<String, String> settings;

    @AfterEach
    void stop() throws Exception {
        if (radius != null) {
            radius.close();
        }
        for (AutoCloseable c : new AutoCloseable[] {a, b, nas}) {
            if (c != null) {
                c.close();
            }
        }
    }

    private void start(Map<String, String> extra) throws Exception {
        a = new FakeHomeServer("secret-a");
        b = new FakeHomeServer("secret-b");
        Path users = Files.writeString(dir.resolve("users"), "local-user  Cleartext-Password := \"pw\"\n");
        settings = new HashMap<>(Map.ofEntries(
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
                Map.entry("nas.local.secret", new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII)),
                Map.entry("proxy.enabled", "true"),
                Map.entry("proxy.timeout", "300ms"),
                Map.entry("proxy.retries", "1"),
                Map.entry("proxy.status.interval", "200ms"),
                Map.entry("home.a.address", "127.0.0.1:" + a.port()),
                Map.entry("home.a.secret", "secret-a"),
                Map.entry("home.b.address", "127.0.0.1:" + b.port()),
                Map.entry("home.b.secret", "secret-b"),
                Map.entry("pool.partner.servers", "a"),
                Map.entry("realm.partner.name", "partner.example"),
                Map.entry("realm.partner.pool", "partner")));
        settings.putAll(extra);
        Config config = Config.of(settings);
        radius = RadiusServer.fromConfig(config, NasRegistry.from(config), AuthPlugins.NONE);
    }

    private String reload(Map<String, String> changes) {
        for (Map.Entry<String, String> e : changes.entrySet()) {
            if (e.getValue() == null) {
                settings.remove(e.getKey());
            } else {
                settings.put(e.getKey(), e.getValue());
            }
        }
        return radius.reload(Config.of(settings));
    }

    private static Map<String, String> with(String... keysAndValues) {
        Map<String, String> m = new HashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            m.put(keysAndValues[i], keysAndValues[i + 1]);
        }
        return m;
    }

    private byte[] pap(String user, String password, byte[] secret) {
        return PacketBuilder.accessRequest(++identifier & 0xFF)
                .messageAuthenticator()
                .attribute(1, user)
                .password(password)
                .secret(secret)
                .build();
    }

    private void sendOnly(int port, byte[] request) throws Exception {
        if (nas == null) {
            nas = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0));
            nas.configureBlocking(false);
        }
        nas.send(ByteBuffer.wrap(request), new InetSocketAddress("127.0.0.1", port));
    }

    /** The code of the answer to {@code request}, waited for up to {@code wait}; -1 when none comes. */
    private int answer(byte[] request, Duration wait) throws Exception {
        ByteBuffer in = ByteBuffer.allocate(4096);
        long deadline = System.nanoTime() + wait.toNanos();
        while (System.nanoTime() < deadline) {
            in.clear();
            if (nas.receive(in) != null && in.get(1) == request[1]) {
                return Arrays.copyOf(in.array(), in.position())[0] & 0xFF;
            }
            Thread.sleep(2);
        }
        return -1;
    }

    private int login(int port, String user) throws Exception {
        byte[] request = pap(user, "pw", AuthAgentTest.SECRET);
        sendOnly(port, request);
        return answer(request, Duration.ofSeconds(3));
    }

    @Test
    void aReloadReplacesTheProxiesWhoseSettingsChangeAndKeepsTheOthers() throws Exception {
        start(Map.of());
        int port = radius.authPort();
        assertThat(login(port, "alice@partner.example")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(a.requests).hasSize(1);
        Proxy started = radius.authAgent().proxy();

        String same = reload(Map.of());
        assertThat(same).doesNotContain("proxies replaced");
        assertThat(login(port, "alice@partner.example")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(radius.authAgent().proxy())
                .as("unchanged: kept, connections and all")
                .isSameAs(started);

        String moved = reload(with("pool.partner.servers", "b"));
        assertThat(moved).contains("proxies replaced: default");
        assertThat(login(port, "alice@partner.example"))
                .as("the pool's new home server answers at once, no restart")
                .isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(b.requests).hasSize(1);
        assertThat(a.requests).as("the old one gets nothing new").hasSize(2);
        assertThat(radius.authAgent().proxy()).isNotSameAs(started);
        Await.until(
                Duration.ofSeconds(5),
                "the replaced proxy closed",
                () -> radius.authAgent().retiring() == 0);

        reload(with("realm.uni.name", "uni.example.edu", "pool.uni.servers", "a", "realm.uni.pool", "uni"));
        assertThat(login(port, "bob@uni.example.edu")).as("a realm added").isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(a.requests).hasSize(3);
        reload(with("realm.uni.name", null, "pool.uni.servers", null, "realm.uni.pool", null));
        assertThat(login(port, "bob@uni.example.edu"))
                .as("the realm taken away: decided here, by the local store, which does not know bob")
                .isEqualTo(RadiusCode.ACCESS_REJECT);
        assertThat(a.requests).hasSize(3);

        Proxy before = radius.authAgent().proxy();
        assertThatThrownBy(() -> reload(with("realm.partner.pool", "nowhere")))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("nowhere");
        settings.put("realm.partner.pool", "partner");
        assertThat(radius.authAgent().proxy()).as("refused: nothing changed").isSameAs(before);
        assertThat(login(port, "alice@partner.example")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(b.requests).hasSize(2);

        assertThatThrownBy(() -> reload(with("home.a.coa", "true")))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("the CoA relay's listener");
        settings.remove("home.a.coa");

        reload(with("proxy.enabled", "false"));
        assertThat(login(port, "alice@partner.example"))
                .as("proxying off: decided here")
                .isEqualTo(RadiusCode.ACCESS_REJECT);
        assertThat(radius.authAgent().proxy()).isNull();
        reload(with("proxy.enabled", "true"));
        assertThat(login(port, "alice@partner.example")).as("and on again").isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(b.requests).hasSize(3);
    }

    @Test
    void aSecondReloadBeforeTheAgentTookTheFirstKeepsTheFirstsProxy() throws Exception {
        start(Map.of());
        int port = radius.authPort();
        Proxy started = radius.authAgent().proxy();
        radius.authAgent().holdSwaps(true);
        try {
            reload(with("pool.partner.servers", "b"));
            Proxy first = radius.authAgent().nextProxy();
            assertThat(first).isNotSameAs(started);
            assertThat(radius.authAgent().proxy()).as("not taken yet").isSameAs(started);
            reload(Map.of()); // the same settings again
            assertThat(radius.authAgent().nextProxy())
                    .as("kept the first reload's proxy, not the one from before it")
                    .isSameAs(first);
        } finally {
            radius.authAgent().holdSwaps(false);
        }
        assertThat(login(port, "alice@partner.example")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(b.requests)
                .as("the pool's home server as the first reload set it")
                .hasSize(1);
        assertThat(a.requests).isEmpty();
    }

    @Test
    void aVirtualServersOwnProxyDrainsItsHomeServersAndRefusesItsUnknownRealms() throws Exception {
        Path users = Files.writeString(dir.resolve("users-pier"), "bob@typo.com  Cleartext-Password := \"pw\"\n");
        start(Map.of("auth.store.local.path", users.toString()));
        reload(with(
                "virtual-server.pier.accounting.port", "0",
                "virtual-server.pier.auth.port", "0",
                "virtual-server.pier.proxy.enabled", "true",
                "virtual-server.pier.proxy.timeout", "300ms",
                "virtual-server.pier.proxy.unknown.realms", "reject",
                "virtual-server.pier.home.pier-a.address", "127.0.0.1:" + a.port(),
                "virtual-server.pier.home.pier-a.secret", "secret-a",
                "virtual-server.pier.home.pier-b.address", "127.0.0.1:" + b.port(),
                "virtual-server.pier.home.pier-b.secret", "secret-b",
                "virtual-server.pier.pool.pier-pool.servers", "pier-a, pier-b",
                "virtual-server.pier.realm.pier.name", "pier.example",
                "virtual-server.pier.realm.pier.pool", "pier-pool",
                "nas.pier-ap.address", "127.0.0.1",
                "nas.pier-ap.secret", "pier-nas-secret",
                "nas.pier-ap.virtual-server", "pier"));
        Await.until(Duration.ofSeconds(5), "pier's port open", () -> radius.authPort("pier") > 0);
        int pier = radius.authPort("pier");
        byte[] secret = "pier-nas-secret".getBytes(StandardCharsets.US_ASCII);
        byte[] first = pap("carol@pier.example", "pw", secret);
        sendOnly(pier, first);
        assertThat(answer(first, Duration.ofSeconds(3))).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(a.requests).as("pier-a first").hasSize(1);

        radius.drained(java.util.Set.of("pier-a")); // a home server only pier's own proxy has
        byte[] drained = pap("carol@pier.example", "pw", secret);
        sendOnly(pier, drained);
        assertThat(answer(drained, Duration.ofSeconds(3))).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(b.requests).as("pier-a drained: pier-b answers").hasSize(1);
        assertThat(a.requests).hasSize(1);
        radius.drained(java.util.Set.of());

        byte[] unknown = pap("bob@typo.com", "pw", secret);
        sendOnly(pier, unknown);
        assertThat(answer(unknown, Duration.ofSeconds(3)))
                .as("pier refuses realms it does not know, though the store has bob")
                .isEqualTo(RadiusCode.ACCESS_REJECT);
        assertThat(login(radius.authPort(), "bob@typo.com"))
                .as("default decides them here, as it always did")
                .isEqualTo(RadiusCode.ACCESS_ACCEPT);
    }

    @Test
    void theInnerProxyFollowsTheRealmsItSendsTo() throws Exception { // ADR 0044: tunnels' inner users
        start(Map.of());
        StoreAccessHandler stores = (StoreAccessHandler) radius.handler();
        assertThat(stores.innerProxy()).as("proxy.inner is off").isNull();
        reload(with("proxy.inner", "true"));
        InnerProxy inner = stores.innerProxy();
        assertThat(inner).as("turned on by a reload").isNotNull();
        assertThat(inner.realm("dave@partner.example")).isNotNull();
        assertThat(inner.realm("dave@uni.example.edu")).isNull();
        reload(with("realm.uni.name", "uni.example.edu", "pool.uni.servers", "a", "realm.uni.pool", "uni"));
        assertThat(stores.innerProxy()).as("a new one with the new realms").isNotSameAs(inner);
        assertThat(stores.innerProxy().realm("dave@uni.example.edu")).isNotNull();
        reload(with("proxy.enabled", "false"));
        assertThat(stores.innerProxy()).as("no proxying, no inner proxy").isNull();
    }

    @Test
    void aRequestInFlightIsAnsweredByTheProxyItWasSentWith() throws Exception {
        start(Map.of("proxy.timeout", "3s")); // a request stays in flight longer than a reload takes
        int port = radius.authPort();
        a.delayMillis = 2_000;
        byte[] request = pap("alice@partner.example", "pw", AuthAgentTest.SECRET);
        sendOnly(port, request);
        Await.until(Duration.ofSeconds(3), "the request at home server a", () -> a.arrived.get() > 0);
        reload(with("pool.partner.servers", "b"));
        Await.until(
                Duration.ofSeconds(3),
                "the old proxy retiring",
                () -> radius.authAgent().retiring() == 1);
        assertThat(answer(request, Duration.ofSeconds(5)))
                .as("a's late answer still reaches the NAS, through the replaced proxy")
                .isEqualTo(RadiusCode.ACCESS_ACCEPT);
        Await.until(
                Duration.ofSeconds(5),
                "closed once answered",
                () -> radius.authAgent().retiring() == 0);
        assertThat(b.requests).as("the request was not sent again elsewhere").isEmpty();
    }

    @Test
    void aVirtualServersOwnProxyComesWithAReloadAndChangesAlone() throws Exception {
        start(Map.of());
        Proxy defaults = radius.authAgent().proxy();
        String added = reload(with(
                "virtual-server.pier.accounting.port", "0",
                "virtual-server.pier.auth.port", "0",
                "virtual-server.pier.proxy.enabled", "true",
                "virtual-server.pier.proxy.timeout", "300ms",
                "virtual-server.pier.home.pier-a.address", "127.0.0.1:" + a.port(),
                "virtual-server.pier.home.pier-a.secret", "secret-a",
                "virtual-server.pier.pool.pier-pool.servers", "pier-a",
                "virtual-server.pier.realm.pier.name", "pier.example",
                "virtual-server.pier.realm.pier.pool", "pier-pool",
                "nas.pier-ap.address", "127.0.0.1",
                "nas.pier-ap.secret", "pier-nas-secret",
                "nas.pier-ap.virtual-server", "pier"));
        assertThat(added).contains("proxies replaced: pier");
        Await.until(Duration.ofSeconds(5), "pier's port open", () -> radius.authPort("pier") > 0);
        int pier = radius.authPort("pier");
        byte[] request = pap("carol@pier.example", "pw", "pier-nas-secret".getBytes(StandardCharsets.US_ASCII));
        sendOnly(pier, request);
        assertThat(answer(request, Duration.ofSeconds(3)))
                .as("a new virtual server's own realm, at once")
                .isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(a.requests).hasSize(1);
        assertThat(radius.authAgent().proxy()).as("default's unchanged: kept").isSameAs(defaults);

        String changed = reload(with(
                "virtual-server.pier.home.pier-a.address",
                "127.0.0.1:" + b.port(),
                "virtual-server.pier.home.pier-a.secret",
                "secret-b"));
        assertThat(changed).contains("proxies replaced: pier").doesNotContain("replaced: default");
        byte[] again = pap("carol@pier.example", "pw", "pier-nas-secret".getBytes(StandardCharsets.US_ASCII));
        sendOnly(pier, again);
        assertThat(answer(again, Duration.ofSeconds(3))).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(b.requests).as("its home server moved").hasSize(1);
        assertThat(radius.authAgent().proxy()).isSameAs(defaults);
        assertThat(login(radius.authPort(), "alice@partner.example"))
                .as("default's realms as they were")
                .isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(a.requests).hasSize(2);
    }

    @Test
    void aRefusedReloadClosesTheProxiesItBuiltAndARewriteTheDictionaryLacksIsRefused() throws Exception {
        start(Map.of());
        // the agent opens its proxies when its thread starts: a login through one makes sure it has
        assertThat(login(radius.authPort(), "alice@partner.example")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        Proxy running = radius.authAgent().proxy();
        int open = Proxy.openNow();
        assertThatThrownBy(() -> reload(with(
                        "pool.partner.servers", "b", // default's proxy is built and opened first
                        "virtual-server.pier.accounting.port", "0",
                        "virtual-server.pier.auth.port", "0",
                        "virtual-server.pier.proxy.enabled", "true",
                        "virtual-server.pier.home.pier-a.address", "127.0.0.1:" + a.port(),
                        "virtual-server.pier.home.pier-a.secret", "secret-a",
                        "virtual-server.pier.pool.pier-pool.servers", "pier-a",
                        "virtual-server.pier.realm.pier.name", "pier.example",
                        "virtual-server.pier.realm.pier.pool", "pier-pool",
                        "virtual-server.pier.realm.pier.post-proxy.remove", "No-Such-Attribute")))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("No-Such-Attribute");
        assertThat(Proxy.openNow())
                .as("the proxy built for default before pier's failed: closed again")
                .isEqualTo(open);
        assertThat(radius.authAgent().proxy()).isSameAs(running);
        assertThat(radius.virtualServers().named("pier")).isNull();
        for (String k : new String[] {
            "pool.partner.servers",
            "virtual-server.pier.accounting.port",
            "virtual-server.pier.auth.port",
            "virtual-server.pier.proxy.enabled",
            "virtual-server.pier.home.pier-a.address",
            "virtual-server.pier.home.pier-a.secret",
            "virtual-server.pier.pool.pier-pool.servers",
            "virtual-server.pier.realm.pier.name",
            "virtual-server.pier.realm.pier.pool",
            "virtual-server.pier.realm.pier.post-proxy.remove"
        }) {
            settings.remove(k);
        }
        settings.put("pool.partner.servers", "a");
        assertThatThrownBy(() -> reload(with("realm.partner.pre-proxy.remove", "No-Such-Attribute")))
                .as("default's own rewrite")
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("No-Such-Attribute");
        settings.remove("realm.partner.pre-proxy.remove");
        assertThat(login(radius.authPort(), "alice@partner.example")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
    }

    @Test
    void theCoaRelayTakesTheNewRealmsAndKeepsItsListener() throws Exception {
        start(Map.of("coa.enabled", "true", "proxy.coa.port", "0", "home.a.coa", "true"));
        CoaRelay relay = radius.coaRelay();
        assertThat(relay).isNotNull();
        assertThat(relay.config().realms()).extracting(ProxyConfig.Realm::name).containsExactly("partner.example");
        reload(with("realm.uni.name", "uni.example.edu", "pool.uni.servers", "a", "realm.uni.pool", "uni"));
        assertThat(relay.config().realms())
                .as("a's new realm: its users' CoA relayed too")
                .extracting(ProxyConfig.Realm::name)
                .containsExactlyInAnyOrder("partner.example", "uni.example.edu");
        assertThat(radius.coaRelay()).as("the same listener").isSameAs(relay);
        assertThatThrownBy(() -> reload(with("proxy.coa.port", "3799")))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("the CoA relay's listener");
        settings.put("proxy.coa.port", "0");
        assertThatThrownBy(() -> reload(with("home.a.coa", "false")))
                .as("no home server relays CoA any more: the listener would go")
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("the CoA relay's listener");
    }

    @Test
    void theInnerProxiesOfVirtualServersWithTheirOwnStoresFollowTheirRealms() throws Exception {
        Path harbourUsers = Files.writeString(dir.resolve("harbour-users"), "guest  Cleartext-Password := \"pw\"\n");
        start(Map.ofEntries(
                Map.entry("proxy.inner", "true"),
                Map.entry("virtual-server.harbour.accounting.port", "0"),
                Map.entry("virtual-server.harbour.auth.port", "0"),
                Map.entry("virtual-server.harbour.auth.stores", "hs"),
                Map.entry("virtual-server.harbour.auth.store.hs.type", "file"),
                Map.entry("virtual-server.harbour.auth.store.hs.path", harbourUsers.toString())));
        int harbour = radius.virtualServers().named("harbour").index();
        StoreAccessHandler own = (StoreAccessHandler) radius.handlerOf(harbour);
        assertThat(own).isNotSameAs(radius.handler());
        assertThat(own.innerProxy().realm("x@partner.example"))
                .as("its own stores, default's realms")
                .isNotNull();
        reload(with("realm.uni.name", "uni.example.edu", "pool.uni.servers", "a", "realm.uni.pool", "uni"));
        assertThat(own.innerProxy().realm("x@uni.example.edu"))
                .as("default's new realm reaches it too")
                .isNotNull();

        reload(with(
                "virtual-server.harbour.proxy.enabled", "true",
                "virtual-server.harbour.proxy.inner", "true",
                "virtual-server.harbour.home.hb.address", "127.0.0.1:" + b.port(),
                "virtual-server.harbour.home.hb.secret", "secret-b",
                "virtual-server.harbour.pool.hp.servers", "hb",
                "virtual-server.harbour.realm.hotel.name", "hotel.example",
                "virtual-server.harbour.realm.hotel.pool", "hp"));
        assertThat(own.innerProxy().realm("x@hotel.example"))
                .as("its own realms now")
                .isNotNull();
        assertThat(own.innerProxy().realm("x@partner.example"))
                .as("never default's")
                .isNull();
        reload(with("realm.partner.strip", "true"));
        assertThat(own.innerProxy().realm("x@hotel.example"))
                .as("default's change leaves harbour's own alone")
                .isNotNull();
        assertThat(own.innerProxy().realm("x@partner.example")).isNull();
        reload(with("virtual-server.harbour.proxy.inner", "false"));
        assertThat(own.innerProxy()).as("its inner proxy off").isNull();
    }

    @Test
    void aRemovedVirtualServersProxyClosesAndOneGivingUpItsRealmsUsesDefaults() throws Exception {
        start(Map.ofEntries(
                Map.entry("virtual-server.pier.accounting.port", "0"),
                Map.entry("virtual-server.pier.auth.port", "0"),
                Map.entry("virtual-server.pier.proxy.enabled", "true"),
                Map.entry("virtual-server.pier.home.pier-a.address", "127.0.0.1:1"),
                Map.entry("virtual-server.pier.home.pier-a.secret", "secret-a"),
                Map.entry("virtual-server.pier.pool.pier-pool.servers", "pier-a"),
                Map.entry("virtual-server.pier.realm.pier.name", "pier.example"),
                Map.entry("virtual-server.pier.realm.pier.pool", "pier-pool"),
                Map.entry("virtual-server.dock.accounting.port", "0"),
                Map.entry("virtual-server.dock.auth.port", "0"),
                Map.entry("virtual-server.dock.proxy.enabled", "true"),
                Map.entry("virtual-server.dock.home.dock-a.address", "127.0.0.1:2"),
                Map.entry("virtual-server.dock.home.dock-a.secret", "secret-a"),
                Map.entry("virtual-server.dock.pool.dock-pool.servers", "dock-a"),
                Map.entry("virtual-server.dock.realm.dock.name", "dock.example"),
                Map.entry("virtual-server.dock.realm.dock.pool", "dock-pool")));
        int pierIndex = radius.virtualServers().named("pier").index();
        int dockIndex = radius.virtualServers().named("dock").index();
        Proxy pier = radius.authAgent().proxy(pierIndex);
        Proxy dock = radius.authAgent().proxy(dockIndex);
        assertThat(pier).isNotSameAs(radius.authAgent().proxy());

        Map<String, String> gone = new HashMap<>();
        settings.keySet().stream()
                .filter(k -> k.startsWith("virtual-server.pier."))
                .forEach(k -> gone.put(k, null));
        reload(gone);
        Await.until(Duration.ofSeconds(5), "pier's proxy closed", pier::closed);

        Map<String, String> givesUp = new HashMap<>();
        settings.keySet().stream()
                .filter(k -> k.startsWith("virtual-server.dock.")
                        && !k.endsWith(".accounting.port")
                        && !k.endsWith(".auth.port"))
                .forEach(k -> givesUp.put(k, null));
        reload(givesUp);
        Await.until(Duration.ofSeconds(5), "dock's own proxy closed", dock::closed);
        assertThat(radius.authAgent().proxy(dockIndex))
                .as("dock now proxies with default's realms")
                .isSameAs(radius.authAgent().proxy());
    }

    @Test
    void aReplacedProxyClosesItsRadsecConnectionsAndItsLookups() throws Exception {
        io.radiusward.testing.TestPki pki = new io.radiusward.testing.TestPki(dir, "home");
        io.radiusward.testing.TestPki.Issued client = pki.client("proxy.corp.test");
        Path clientPem = io.radiusward.testing.TestPki.write(
                dir.resolve("proxy.pem"), "CERTIFICATE", client.certificate().getEncoded());
        Path clientKey = io.radiusward.testing.TestPki.write(
                dir.resolve("proxy.key"),
                "PRIVATE KEY",
                client.keys().getPrivate().getEncoded());
        try (io.radiusward.testing.StreamResponder home = new io.radiusward.testing.StreamResponder(
                "radsec".getBytes(StandardCharsets.US_ASCII),
                io.radiusward.testing.TestPki.clientContext(pki.server, pki.ca),
                0)) {
            start(Map.ofEntries(
                    Map.entry("home.t.address", home.address()),
                    Map.entry("home.t.transport", "tls"),
                    Map.entry("home.t.tls.certificate", clientPem.toString()),
                    Map.entry("home.t.tls.key", clientKey.toString()),
                    Map.entry("home.t.tls.ca", pki.caPem.toString()),
                    Map.entry("home.t.tls.name", "radius.home.test"),
                    Map.entry("pool.tls.servers", "t"),
                    Map.entry("realm.tls.name", "tls.example"),
                    Map.entry("realm.tls.pool", "tls"),
                    Map.entry("proxy.discovery.tls.ca", pki.caPem.toString()),
                    Map.entry("proxy.discovery.dns.server", "127.0.0.1:1"),
                    Map.entry("realm.roam.name", "roam.example"),
                    Map.entry("realm.roam.discover", "true")));
            Proxy running = radius.authAgent().proxy();
            assertThat(running.discovered()).isNotNull();
            sendOnly(radius.authPort(), pap("alice@tls.example", "pw", AuthAgentTest.SECRET));
            Await.until(Duration.ofSeconds(10), "the RadSec connection open", () -> home.openConnections() == 1);

            int accepted = home.connections.get();
            reload(
                    with( // t goes: nothing of the new proxy connects to it, not even its status checks
                            "realm.tls.pool", "partner",
                            "pool.tls.servers", null,
                            "home.t.address", null,
                            "home.t.transport", null,
                            "home.t.tls.certificate", null,
                            "home.t.tls.key", null,
                            "home.t.tls.ca", null,
                            "home.t.tls.name", null));
            Await.until(Duration.ofSeconds(10), "the replaced proxy closed", running::closed);
            assertThat(running.discovered().closed())
                    .as("its DNS lookups shut down")
                    .isTrue();
            Await.until(Duration.ofSeconds(10), "its RadSec connection closed", () -> home.openConnections() == 0);
            assertThat(home.connections.get()).as("and none opened again").isEqualTo(accepted);
            assertThat(login(radius.authPort(), "alice@tls.example"))
                    .as("the realm's new pool")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
        }
    }

    @Test
    void proxyingWithoutAuthenticationIsRefusedByAReload() throws Exception {
        a = new FakeHomeServer("secret-a");
        settings = new HashMap<>(Map.ofEntries(
                Map.entry("server.id", "1"),
                Map.entry("server.listen.host", "127.0.0.1"),
                Map.entry("server.listen.port", "0"),
                Map.entry("server.aeron.dir", dir.resolve("aeron").toString()),
                Map.entry("cluster.members", "localhost"),
                Map.entry("cluster.base.port", Integer.toString(io.radiusward.testing.Ports.freePortBase(1))),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "s")));
        Config config = Config.of(settings);
        radius = RadiusServer.fromConfig(config, NasRegistry.from(config), AuthPlugins.NONE);
        assertThat(radius.authAgent()).isNull();
        assertThatThrownBy(() -> reload(with(
                        "proxy.enabled", "true",
                        "home.a.address", "127.0.0.1:" + a.port(),
                        "home.a.secret", "secret-a",
                        "pool.p.servers", "a",
                        "realm.r.name", "partner.example",
                        "realm.r.pool", "p")))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("proxy.enabled: needs server.auth.enabled");
    }

    @Test
    void theReportsAndMetricsReadTheProxiesWhileReloadsReplaceThem() throws Exception {
        start(Map.of());
        java.util.concurrent.atomic.AtomicReference<Throwable> failed =
                new java.util.concurrent.atomic.AtomicReference<>();
        java.util.concurrent.atomic.AtomicBoolean done = new java.util.concurrent.atomic.AtomicBoolean();
        java.util.concurrent.atomic.AtomicInteger reads = new java.util.concurrent.atomic.AtomicInteger();
        Thread reader = new Thread(() -> {
            while (!done.get()) {
                try {
                    String metrics = radius.metrics();
                    radius.proxyReports();
                    if (!metrics.contains("radiusward_server_proxy_requests_total")) {
                        throw new AssertionError("no proxy metrics: " + metrics.length());
                    }
                    reads.incrementAndGet();
                } catch (Throwable t) {
                    failed.compareAndSet(null, t);
                }
            }
        });
        reader.start();
        try {
            for (int i = 0; i < 20; i++) {
                reload(with("pool.partner.servers", i % 2 == 0 ? "b" : "a"));
            }
        } finally {
            done.set(true);
            reader.join(10_000);
        }
        assertThat(failed.get()).as("read while replaced").isNull();
        assertThat(reads.get()).isPositive();
        assertThat(login(radius.authPort(), "alice@partner.example")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        Await.until(
                Duration.ofSeconds(10),
                "every replaced proxy closed",
                () -> radius.authAgent().retiring() == 0);
    }

    @Test
    void anUnknownRealmIsRejectedWithoutAskingTheStoresAndALocalOneIsNot() throws Exception { // ADR 0079
        Path users = Files.writeString(dir.resolve("users-realms"), """
                bob@typo.com          Cleartext-Password := "pw"
                alice@example.org     Cleartext-Password := "pw"
                carol                 Cleartext-Password := "pw"
                """);
        start(Map.of("auth.store.local.path", users.toString()));
        int port = radius.authPort();
        assertThat(login(port, "bob@typo.com"))
                .as("by default a realm no entry names is decided here: the store knows bob")
                .isEqualTo(RadiusCode.ACCESS_ACCEPT);

        reload(with("proxy.unknown.realms", "reject", "proxy.local.realms", "example.org"));
        Await.until(
                Duration.ofSeconds(5),
                "the new proxy taken",
                () -> radius.authAgent().proxy().config().refuseUnknownRealms());
        assertThat(ProxyReport.json(radius.authAgent().proxy(), java.util.List.of("default")))
                .as("the report says so, for the console")
                .contains("\"unknownRealms\":\"reject\",\"localRealms\":[\"example.org\"]");
        assertThat(login(port, "bob@typo.com"))
                .as("refused before any store is asked: the store would have said yes")
                .isEqualTo(RadiusCode.ACCESS_REJECT);
        assertThat(login(port, "alice@example.org")).as("a local realm").isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(login(port, "carol")).as("no realm").isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(login(port, "alice@partner.example"))
                .as("a proxied realm still goes to its home servers")
                .isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(a.requests).hasSize(1);

        reload(with("proxy.unknown.realms", "local"));
        assertThat(login(port, "bob@typo.com")).as("allowed again by a reload").isEqualTo(RadiusCode.ACCESS_ACCEPT);
    }

    @Test
    void aDrainedHomeServerStaysDrainedInTheProxyAReloadBuilds() throws Exception { // ADR 0079 with ADR 0078
        start(Map.of("pool.partner.servers", "a, b"));
        int port = radius.authPort();
        assertThat(login(port, "alice@partner.example")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(a.requests).hasSize(1);
        radius.drained(java.util.Set.of("a"));
        assertThat(login(port, "alice@partner.example")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(b.requests).as("a drained").hasSize(1);
        Proxy before = radius.authAgent().proxy();
        reload(with("proxy.retries", "2")); // default's proxy replaced
        Await.until(
                Duration.ofSeconds(5),
                "the new proxy taken",
                () -> radius.authAgent().proxy() != before);
        assertThat(login(port, "alice@partner.example")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(a.requests).as("still drained in the new proxy").hasSize(1);
        assertThat(b.requests).hasSize(2);
        radius.drained(java.util.Set.of());
        assertThat(login(port, "alice@partner.example")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        assertThat(a.requests).as("resumed").hasSize(2);
    }
}

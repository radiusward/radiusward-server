/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.auth.IdentityStore;
import io.radiusward.auth.IdentityStoreProvider;
import io.radiusward.auth.StoreUnavailableException;
import io.radiusward.auth.UserRecord;
import io.radiusward.client.TacacsClient;
import io.radiusward.common.config.Config;
import io.radiusward.server.TacacsAgent.Counter;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.testing.Await;
import io.radiusward.testing.TestPki;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * TACACS+ command authorization through the real RADIUS server (ADR 0070, T5): shells started with the rules'
 * privilege and timers, commands permitted or denied by command sets, users' groups from an identity store, a store
 * that cannot answer, the rules file read again when it changes, decisions in the authentication log.
 */
@Epic("Authorization")
@Feature("TACACS+")
@Link(name = "ADR 0070", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0070-tacacs-plus.md")
class TacacsAuthorizationIT {

    private static final String KEY = "tac_plus_key";

    static final String RULES = """
            commands show-only
                permit  show .*
                permit  ping .*
                deny    .*

            group:NetOps      priv-lvl=15  commands=all  timeout=120
            group:Helpdesk    devices=local*  priv-lvl=1  commands=show-only  idletime=10
            """;

    @TempDir
    static Path dir;

    static TestPki pki;

    /** Users and their groups, as a directory would know them; {@code down} cannot be looked up. */
    private static final Map<String, List<String>> USERS =
            Map.of("alice", List.of("NetOps"), "dave", List.of("helpdesk"), "eve", List.of());

    private static volatile CountDownLatch stuck;

    private RadiusServer radiusServer;
    private TacacsAgent agent;
    private Path rules;

    @BeforeAll
    static void certificates() throws Exception {
        pki = new TestPki(dir, "tacacs-author");
    }

    @AfterEach
    void stop() {
        if (stuck != null) {
            stuck.countDown();
            stuck = null;
        }
        if (radiusServer != null) {
            radiusServer.close();
        }
    }

    /** Lookups the directory answered: a check asks each store once. */
    private static final java.util.concurrent.atomic.AtomicInteger LOOKUPS =
            new java.util.concurrent.atomic.AtomicInteger();

    private static IdentityStore directory() {
        return new IdentityStore() {
            @Override
            public Optional<UserRecord> lookup(String userName) throws StoreUnavailableException {
                LOOKUPS.incrementAndGet();
                CountDownLatch wait = stuck;
                if (wait != null) {
                    try {
                        wait.await(10, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
                if (userName.equals("down")) {
                    throw new StoreUnavailableException("directory unreachable");
                }
                List<String> groups = USERS.get(userName);
                return groups == null
                        ? Optional.empty()
                        : Optional.of(new UserRecord(
                                userName,
                                List.of(),
                                List.of(),
                                groups.stream()
                                        .map(g -> new UserRecord.Group(g, List.of(), List.of()))
                                        .toList()));
            }

            @Override
            public void close() {}
        };
    }

    private void start(Map<String, String> extra) throws Exception {
        rules = Files.writeString(dir.resolve("tacacs-" + System.nanoTime() + ".rules"), RULES);
        Map<String, String> settings = new HashMap<>(Map.ofEntries(
                Map.entry("auth.stores", "dir"),
                Map.entry("auth.store.dir.type", "memory-directory"),
                Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                Map.entry("auth.log.dir", dir.resolve("auth-log").toString()),
                Map.entry("tacacs.enabled", "true"),
                Map.entry("tacacs.tls.port", "0"),
                Map.entry("tacacs.plain.port", "0"),
                Map.entry("tacacs.tls.certificate", pki.serverPem.toString()),
                Map.entry("tacacs.tls.key", pki.serverKey.toString()),
                Map.entry("tacacs.tls.ca", pki.caPem.toString()),
                Map.entry("tacacs.rules", rules.toString()),
                Map.entry("tacacs.rules.reload.interval", "100ms"),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "radius-secret"),
                Map.entry("nas.local.tacacs", "true"),
                Map.entry("nas.local.tacacs.key", KEY)));
        settings.putAll(extra);
        Config config = Config.of(settings);
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        radiusServer = RadiusServer.builder(
                        UdpAgentTest.config(
                                Duration.ZERO,
                                1024,
                                dir.resolve("aeron-" + System.nanoTime()).toString()),
                        NasRegistry.from(config))
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(
                        config,
                        auth,
                        AuthPlugins.stores(IdentityStoreProvider.of("memory-directory", c -> directory()))))
                .tacacs(TacacsConfig.from(config, "127.0.0.1"))
                .virtualServers(VirtualServers.from(config, "127.0.0.1", 0, 0))
                .start();
        radiusServer.authLog(config);
        agent = radiusServer.tacacsAgent();
    }

    private TacacsClient plain() {
        return TacacsClient.plain("127.0.0.1", radiusServer.tacacsPort(false), KEY);
    }

    @Test
    void aShellStartsWithTheRulesPrivilegeAndTimers() throws Exception {
        start(Map.of());
        try (TacacsClient client = plain();
                TacacsClient tls = TacacsClient.tls(
                        "127.0.0.1",
                        radiusServer.tacacsPort(true),
                        TestPki.clientContext(pki.client("nas-1"), pki.ca, "TLSv1.3"))) {
            TacacsClient.Reply netops = client.authorize("alice", "service=shell", "cmd=");
            assertThat(netops.status()).isEqualTo(Tacacs.AUTHOR_STATUS_PASS_ADD);
            assertThat(netops.arguments()).containsExactly("priv-lvl=15", "timeout=120");
            assertThat(tls.authorize("dave", "service=shell", "cmd=").arguments())
                    .as("group names ignore case; over TLS")
                    .containsExactly("priv-lvl=1", "idletime=10");
            TacacsClient.Reply nobody = client.authorize("eve", "service=shell", "cmd=");
            assertThat(nobody.status()).isEqualTo(Tacacs.AUTHOR_STATUS_FAIL);
            assertThat(nobody.serverMessage()).isEqualTo("not authorized");
            assertThat(client.authorize("stranger", "service=shell", "cmd=").passed())
                    .as("not in any store: no groups")
                    .isFalse();
            assertThat(client.authorize("alice", "service=ppp", "protocol=ip").passed())
                    .isFalse();
        }
        assertThat(agent.get(false, Counter.AUTHORIZED)).isEqualTo(1);
        assertThat(agent.get(true, Counter.AUTHORIZED)).isEqualTo(1);
        assertThat(agent.get(false, Counter.DENIED)).isEqualTo(3);
    }

    @Test
    void aCheckWhileTheStoresDoNotAnswerSaysSoAndOneWithGroupsGivenDoesNotAskThem() throws Exception {
        start(Map.of());
        String token = "a-config-token-of-16";
        com.sun.net.httpserver.HttpServer http =
                com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        http.createContext(
                "/tacacs/",
                new TacacsApi(ApiTokens.of("config.api.token", token, radiusServer.virtualServers()), radiusServer));
        http.start();
        try (java.net.http.HttpClient client = java.net.http.HttpClient.newHttpClient()) {
            String url = "http://127.0.0.1:" + http.getAddress().getPort() + "/tacacs/check";
            java.util.function.Function<String, java.net.http.HttpResponse<String>> check = body -> {
                try {
                    return client.send(
                            java.net.http.HttpRequest.newBuilder(java.net.URI.create(url))
                                    .header("Authorization", "Bearer " + token)
                                    .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body))
                                    .build(),
                            java.net.http.HttpResponse.BodyHandlers.ofString());
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            };
            var down = check.apply("{\"user\":\"down\",\"device\":\"local\"}");
            assertThat(down.statusCode())
                    .as("groups from the stores, which do not answer")
                    .isEqualTo(503);
            assertThat(down.body()).contains("directory unreachable");
            assertThat(check.apply("{\"user\":\"down\",\"groups\":\"NetOps\",\"device\":\"local\"}")
                            .statusCode())
                    .as("groups given: the stores are not asked")
                    .isEqualTo(200);
            int before = LOOKUPS.get();
            assertThat(check.apply("{\"user\":\"alice\",\"device\":\"local\"}").body())
                    .as("the store that knows her")
                    .contains("\"groupsFrom\":\"stores\",\"knownIn\":\"dir\",\"groups\":[\"NetOps\"]");
            assertThat(LOOKUPS.get() - before)
                    .as("her groups and the store that knows her from one lookup")
                    .isEqualTo(1);
            assertThat(check.apply("{\"user\":\"nobody\",\"device\":\"local\"}").body())
                    .as("no store knows the user: no knownIn")
                    .contains("\"groupsFrom\":\"stores\",\"groups\":[]")
                    .doesNotContain("knownIn");
        } finally {
            http.stop(0);
        }
    }

    @Test
    void commandsArePermittedByTheCommandSets() throws Exception {
        start(Map.of());
        try (TacacsClient client = plain()) {
            assertThat(client.authorize("alice", "service=shell", "cmd=reload", "cmd-arg=<cr>")
                            .passed())
                    .isTrue();
            assertThat(client.authorize("dave", "service=shell", "cmd=show", "cmd-arg=running-config", "cmd-arg=<cr>")
                            .passed())
                    .isTrue();
            assertThat(client.authorize("dave", "service=shell", "cmd=configure", "cmd-arg=terminal")
                            .passed())
                    .isFalse();
            assertThat(client.authorize("dave", "service=shell", "cmd=reload").passed())
                    .isFalse();
            assertThat(client.authorize(
                                    "dave",
                                    "service=shell",
                                    "cmd=enable",
                                    "cmd-arg=secret",
                                    "cmd-arg=5",
                                    "cmd-arg=$1$x9")
                            .passed())
                    .isFalse();
        }
        Path log = dir.resolve("auth-log");
        Await.until(Duration.ofSeconds(10), "decisions in the authentication log", () -> {
            try (Stream<Path> files = Files.list(log)) {
                String all = files.map(p -> {
                            try {
                                return Files.readString(p);
                            } catch (java.io.IOException e) {
                                return "";
                            }
                        })
                        .reduce("", String::concat);
                return all.contains("TACACS+ authorization of show running-config: permitted by show-only")
                        && all.contains("TACACS+ authorization of configure terminal: denied by show-only")
                        && all.contains("\"protocol\":\"tacacs\",\"command\":\"configure terminal\"}")
                        // the log keeps no secrets: the word after secret is hidden, as in traces
                        && all.contains("\"command\":\"enable secret 5 <hidden>\"")
                        && !all.contains("$1$x9");
            } catch (java.io.IOException e) {
                return false;
            }
        });
    }

    @Test
    void aLoginIsLoggedAsTacacsWithItsMethodStoreAndGroupsAndAShellStartAsShell() throws Exception {
        start(Map.of());
        try (TacacsClient client = plain()) {
            assertThat(client.pap("alice", "no-password-stored").passed()).isFalse();
            assertThat(client.authorize("alice", "service=shell", "cmd=").passed())
                    .isTrue();
        }
        Path log = dir.resolve("auth-log");
        Await.until(Duration.ofSeconds(10), "the login and the shell's start in the authentication log", () -> {
            try (Stream<Path> files = Files.list(log)) {
                List<String> lines = files.flatMap(p -> {
                            try {
                                return Files.readAllLines(p).stream();
                            } catch (java.io.IOException e) {
                                return Stream.empty();
                            }
                        })
                        .toList();
                boolean login = lines.stream()
                        .anyMatch(l -> l.contains("\"user\":\"alice\"")
                                && l.contains("\"result\":\"reject\"")
                                && l.contains("\"protocol\":\"tacacs\"")
                                && !l.contains("\"command\"")
                                && l.contains("\"method\":\"PAP\"")
                                && l.contains("\"store\":\"dir\"")
                                && l.contains("\"groups\":\"NetOps\""));
                boolean shell = lines.stream()
                        .anyMatch(l -> l.contains("\"user\":\"alice\"") && l.contains("\"command\":\"shell\""));
                return login && shell;
            } catch (java.io.IOException e) {
                return false;
            }
        });
    }

    @Test
    void anAuthorizationIsLoggedUnderItsDevicesVirtualServerWithItsCommand() throws Exception {
        start(Map.of(
                "virtual-server.lounge.tacacs.plain.port", "0",
                "virtual-server.lounge.tacacs.tls.port", "0",
                "nas.local.virtual-server", "lounge"));
        int lounge = radiusServer.streamPort("lounge", "tacacs-plain");
        assertThat(lounge).isPositive();
        try (TacacsClient client = TacacsClient.plain("127.0.0.1", lounge, KEY)) {
            assertThat(client.authorize("dave", "service=shell", "cmd=configure", "cmd-arg=terminal")
                            .passed())
                    .isFalse();
        }
        Path log = dir.resolve("auth-log");
        Await.until(Duration.ofSeconds(10), "the decision under lounge", () -> {
            try (Stream<Path> files = Files.list(log)) {
                return files.map(p -> {
                            try {
                                return Files.readString(p);
                            } catch (java.io.IOException e) {
                                return "";
                            }
                        })
                        .anyMatch(text -> text.contains(
                                        "\"virtualServer\":\"lounge\",\"nas\":\"local\",\"user\":" + "\"dave\"")
                                && text.contains("\"protocol\":\"tacacs\",\"command\":\"configure" + " terminal\""));
            } catch (java.io.IOException e) {
                return false;
            }
        });
    }

    @Test
    void aStoreThatCannotAnswerGetsAnErrorSoTheDeviceGoesOn() throws Exception {
        start(Map.of());
        try (TacacsClient client = plain()) {
            TacacsClient.Reply r = client.authorize("down", "service=shell", "cmd=show");
            assertThat(r.status()).isEqualTo(Tacacs.AUTHOR_STATUS_ERROR);
            assertThat(r.serverMessage()).isEqualTo("identity stores unavailable");
        }
        assertThat(agent.get(false, Counter.AUTHORIZATION_ERRORS)).isEqualTo(1);
    }

    @Test
    void theRulesAreReadAgainWhenTheyChange() throws Exception {
        start(Map.of());
        try (TacacsClient client = plain()) {
            assertThat(client.authorize("eve", "service=shell", "cmd=").passed())
                    .isFalse();
            Files.writeString(rules, RULES + "eve priv-lvl=1\n");
            Files.setLastModifiedTime(rules, FileTime.fromMillis(System.currentTimeMillis() + 5_000));
            Await.until(Duration.ofSeconds(10), "eve allowed by the new rule", () -> {
                try {
                    return client.authorize("eve", "service=shell", "cmd=").passed();
                } catch (java.io.IOException e) {
                    return false;
                }
            });
            Files.writeString(rules, "eve color=red\n"); // broken: the rules in use stay
            Files.setLastModifiedTime(rules, FileTime.fromMillis(System.currentTimeMillis() + 10_000));
            Await.until(Duration.ofSeconds(10), "the broken file seen and refused", () -> {
                try {
                    client.authorize("eve", "service=shell", "cmd="); // a request makes the workers look again
                } catch (java.io.IOException e) {
                    return false;
                }
                return MetricsText.sum(
                                radiusServer.metrics(),
                                "radiusward_server_tacacs_rules_reloads_total",
                                "result=\"failed\"")
                        >= 1;
            });
            assertThat(client.authorize("eve", "service=shell", "cmd=").passed())
                    .isTrue();
        }
    }

    /** SIGHUP and {@code POST /reload} (ADR 0054) read the rules again, also with the change check off. */
    @Test
    void aReloadOfTheConfigurationReadsTheRulesAgain() throws Exception {
        start(Map.of("tacacs.rules.reload.interval", "0s"));
        Config config = Config.of(Map.of(
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", "radius-secret",
                "nas.local.tacacs", "true", // the device as at start: a reload without it would remove it
                "nas.local.tacacs.key", KEY,
                "auth.stores", "dir",
                "auth.store.dir.type", "memory-directory",
                "auth.plugins.dir", dir.resolve("no-plugins").toString()));
        try (TacacsClient client = plain()) {
            assertThat(client.authorize("eve", "service=shell", "cmd=").passed())
                    .isFalse();
            Files.writeString(rules, RULES + "eve priv-lvl=1\n");
            assertThat(client.authorize("eve", "service=shell", "cmd=").passed())
                    .as("not checked for changes")
                    .isFalse();
            assertThat(radiusServer.reload(config)).endsWith("TACACS+ rules: 3; nothing changed");
            assertThat(client.authorize("eve", "service=shell", "cmd=").passed())
                    .isTrue();

            Files.writeString(rules, "eve color=red\n");
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> radiusServer.reload(config))
                    .isInstanceOf(io.radiusward.common.config.ConfigException.class)
                    .hasMessageContaining("unknown setting color");
            assertThat(client.authorize("eve", "service=shell", "cmd=").passed())
                    .as("a reload that does not load changes nothing")
                    .isTrue();
        }
    }

    @Test
    void aDecisionThatTakesTooLongGetsAnErrorAndTheWorkersAreLimited() throws Exception {
        start(Map.of("tacacs.auth.timeout", "300ms", "tacacs.authorization.pending", "1"));
        stuck = new CountDownLatch(1);
        try (TacacsClient first = plain();
                TacacsClient second = plain()) {
            Thread late = Thread.ofVirtual().start(() -> {
                try {
                    TacacsClient.Reply r = first.authorize("alice", "service=shell", "cmd=");
                    assertThat(r.status()).isEqualTo(Tacacs.AUTHOR_STATUS_ERROR);
                } catch (java.io.IOException e) {
                    throw new AssertionError(e);
                }
            });
            Await.until(
                    Duration.ofSeconds(5),
                    "the first with the workers",
                    () -> agent.authorizations().inUse() == 1);
            TacacsClient.Reply busy = second.authorize("alice", "service=shell", "cmd=");
            assertThat(busy.status()).as("no slot left").isEqualTo(Tacacs.AUTHOR_STATUS_ERROR);
            late.join(5_000);
            stuck.countDown();
            Await.until(
                    Duration.ofSeconds(5),
                    "the late decision let go",
                    () -> agent.staleReplies() == 1 && agent.authorizations().inUse() == 0);
        }
        assertThat(agent.get(false, Counter.AUTH_BUSY)).isEqualTo(1);
        assertThat(agent.get(false, Counter.AUTH_TIMEOUTS)).isEqualTo(1);
        assertThat(radiusServer.metrics()).contains("radiusward_server_tacacs_replies_stale_total{server=\"1\"} 1");
    }

    /** ADR 0052, amended: TACACS+ traced too: a command's rule, command set and pattern; a login decided by the stores. */
    @Test
    void aTracedUsersCommandsAndLoginsSayWhichRuleDecided() throws Exception {
        start(Map.of());
        radiusServer.trace(Config.of(Map.of("trace.users", "dave, alice, eve, down")));
        List<Tracer.Row> rows = new java.util.concurrent.CopyOnWriteArrayList<>();
        radiusServer.tracer().store(rows::add);
        try (TacacsClient client = plain()) {
            assertThat(client.authorize("dave", "service=shell", "cmd=show", "cmd-arg=running-config", "cmd-arg=<cr>")
                            .passed())
                    .isTrue();
            assertThat(client.authorize("dave", "service=shell", "cmd=configure", "cmd-arg=terminal")
                            .passed())
                    .isFalse();
            assertThat(client.authorize("eve", "service=shell", "cmd=").passed())
                    .isFalse();
            assertThat(client.authorize("alice", "service=shell", "cmd=").passed())
                    .isTrue();
            assertThat(client.authorize("bob", "service=shell", "cmd=").passed())
                    .as("not traced: no condition for bob")
                    .isFalse();
            assertThat(client.pap("alice", "no-password-stored").passed()).isFalse();
            assertThat(client.authorize("down", "service=shell", "cmd=").passed())
                    .as("its store cannot answer")
                    .isFalse();
        }
        Await.until(Duration.ofSeconds(10), "every traced request kept", () -> rows.size() == 6);
        Tracer.Row down =
                rows.stream().filter(r -> "down".equals(r.user())).findFirst().orElseThrow();
        assertThat(down.decision()).as("ERROR: no decision").isEqualTo("no answer");
        assertThat(down.steps())
                .contains("{\"stage\":\"decision\",\"text\":\"identity stores unavailable (directory"
                        + " unreachable): ERROR, so the device goes on to its next authorization method\"}");
        assertThat(rows).extracting(Tracer.Row::protocol).containsOnly("tacacs");
        assertThat(rows).extracting(Tracer.Row::user).doesNotContain("bob");

        Tracer.Row show = rows.stream()
                .filter(r -> r.request() != null && r.request().contains("show running-config"))
                .findFirst()
                .orElseThrow();
        assertThat(show.decision()).isEqualTo("Access-Accept");
        assertThat(show.nas()).isEqualTo("local");
        assertThat(show.steps())
                .contains("{\"stage\":\"request\",\"text\":\"request: TACACS+ authorization of show running-config,"
                        + " service shell, privilege")
                .contains("{\"stage\":\"group\",\"text\":\"group membership of dave: helpdesk\"}")
                .contains("{\"stage\":\"rule\",\"text\":\"rule at line 7 of the TACACS+ rules matches dave on local\"}")
                .contains("rule permits it: command set show-only, pattern show .*");

        Tracer.Row configure = rows.stream()
                .filter(r -> r.request() != null && r.request().contains("configure terminal"))
                .findFirst()
                .orElseThrow();
        assertThat(configure.decision()).isEqualTo("Access-Reject");
        assertThat(configure.steps())
                .contains("{\"stage\":\"decision\",\"text\":\"denied by show-only of line 7," + " pattern .*\"}");

        Tracer.Row eve =
                rows.stream().filter(r -> "eve".equals(r.user())).findFirst().orElseThrow();
        assertThat(eve.steps())
                .contains("group membership of eve: none (in no store, or no groups)")
                .contains("{\"stage\":\"decision\",\"text\":\"rule: none of the TACACS+ rules matches eve on local\"}");

        Tracer.Row shell = rows.stream()
                .filter(r -> "alice".equals(r.user())
                        && r.request() != null
                        && r.request().contains("a shell"))
                .findFirst()
                .orElseThrow();
        assertThat(shell.steps()).contains("rule permits it: shell by line 6, granting priv-lvl=15");

        Tracer.Row login = rows.stream()
                .filter(r -> "alice".equals(r.user()) && r.steps().contains("TACACS+ login"))
                .findFirst()
                .orElseThrow();
        assertThat(login.decision()).isEqualTo("Access-Reject");
        assertThat(login.steps())
                .contains("{\"stage\":\"tacacs\",\"text\":\"TACACS+ login from device local:")
                .doesNotContain("\"stage\":\"reply\"");
    }

    /** TACACS+ without rules has no authorizations to trace: traces still start, and its logins are traced. */
    @Test
    void tracesStartOnAServerWhoseTacacsHasNoRules() throws Exception {
        start(Map.of("tacacs.rules", ""));
        assertThat(agent.authorizations()).as("no rules: no authorization").isNull();
        radiusServer.trace(Config.of(Map.of("trace.users", "alice")));
        List<Tracer.Row> rows = new java.util.concurrent.CopyOnWriteArrayList<>();
        radiusServer.tracer().store(rows::add);
        try (TacacsClient client = plain()) {
            assertThat(client.pap("alice", "no-password-stored").passed()).isFalse();
        }
        Await.until(Duration.ofSeconds(10), "the login traced", () -> rows.size() == 1);
        assertThat(rows.getFirst().protocol()).isEqualTo("tacacs");
    }
}

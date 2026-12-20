/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A test of a login (V5g) with a virtual server's real handler over a users file: decided as a request from the
 * network is, told step by step, and nothing leased or held: a pool whose database is unreachable would leave a real
 * request unanswered, a test still says which pool.
 */
class LoginTestTest {

    @TempDir
    Path dir;

    private StoreAccessHandler handler;
    private final VirtualServers.VirtualServer harbour = VirtualServers.from(
                    Config.of(Map.of(
                            "virtual-server.harbour.accounting.port",
                            "21813",
                            "virtual-server.harbour.auth.port",
                            "21812")),
                    "127.0.0.1",
                    1813,
                    1812)
            .named("harbour");

    @BeforeEach
    void handler() throws Exception {
        Path users = Files.writeString(dir.resolve("users"), """
                nemo    Cleartext-Password := "arctangent", Simultaneous-Use := 2, Pool-Name := "staff"
                        Session-Timeout = 3600
                dory    Cleartext-Password := "keep-swimming"
                        Session-Timeout = 600
                """);
        Config config = Config.of(Map.of(
                "auth.stores", "local",
                "auth.store.local.type", "file",
                "auth.store.local.path", users.toString(),
                "auth.pools", "staff",
                "auth.pool.staff.range", "10.9.0.10-10.9.0.20",
                "auth.pool.sql.url", "jdbc:postgresql://127.0.0.1:1/pools"));
        handler = new StoreAccessHandler(
                AuthStores.from(config, 1, HandlerFixture.DICTIONARY, AuthPlugins.NONE),
                HandlerFixture.DICTIONARY,
                System::currentTimeMillis);
        handler.policies(AccessPolicies.from(config, HandlerFixture.DICTIONARY));
    }

    @AfterEach
    void close() {
        handler.close();
    }

    private LoginTest.Result test(String user, String password) {
        return LoginTest.run(
                handler,
                HandlerFixture.DICTIONARY,
                NasClient.builder("login-test", 0).build(),
                harbour,
                7L,
                user,
                password,
                Map.of("Called-Station-Id", "00-11-22-33-44-55:Harbour"));
    }

    @Test
    void theRightPasswordIsAcceptedWithWhatTheNetworkWouldGetAndNothingLeasedOrHeld() {
        LoginTest.Result r = test("nemo", "arctangent");
        assertThat(r.decision()).isEqualTo("Access-Accept");
        assertThat(r.steps())
                .anyMatch(s -> s.startsWith("request: ")
                        && s.contains("User-Name = nemo")
                        && s.contains("Called-Station-Id = 00-11-22-33-44-55:Harbour"))
                .anyMatch(s -> s.contains("address from pool staff: not leased in a test"))
                .anyMatch(s -> s.equals("Simultaneous-Use: at most 2 at once; not counted in a test"))
                .anyMatch(s -> s.startsWith("reply: ") && s.contains("Session-Timeout = 3600"));
        assertThat(String.join("\n", r.steps())).as("never the password").doesNotContain("arctangent");
    }

    @Test
    void aPasswordLongerThanRadiusAllowsIsNotTested() {
        LoginTest.Result r = test("nemo", "x".repeat(129));
        assertThat(r.decision()).isEqualTo("not tested");
        assertThat(r.reason()).isEqualTo("the password is longer than 128 bytes");
    }

    @Test
    void aWrongPasswordOrAnUnknownUserIsRejectedAndSaysWhy() {
        LoginTest.Result wrong = test("dory", "forgot");
        assertThat(wrong.decision()).isEqualTo("Access-Reject");
        assertThat(String.join("\n", wrong.steps())).doesNotContain("forgot");
        LoginTest.Result unknown = test("marlin", "x");
        assertThat(unknown.decision()).isEqualTo("Access-Reject");
        assertThat(unknown.reason() + String.join(" ", unknown.steps())).containsIgnoringCase("marlin");
    }
}

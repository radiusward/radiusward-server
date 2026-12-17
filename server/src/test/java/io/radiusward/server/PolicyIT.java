/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.client.PacketBuilder;
import io.radiusward.client.RadiusClient;
import io.radiusward.client.Response;
import io.radiusward.common.config.Config;
import io.radiusward.testing.Await;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The rule layer (ADR 0051) and TOTP (ADR 0053) through a running RADIUS server, over its socket: rules shaping an
 * Access-Accept by the request and rejecting by the user name, a changed rules file reloaded and a broken one ignored;
 * a TOTP user challenged after the right password and accepted once with the code, or with the code after the password.
 */
class PolicyIT {

    private static final String SECRET = new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII);
    private static final int WIRELESS = 19; // NAS-Port-Type = Wireless-802.11
    private static final int SESSION_TIMEOUT = 27;
    private static final int FILTER_ID = 11;
    private static final int REPLY_MESSAGE = 18;
    private static final int STATE = 24;

    @TempDir
    static Path dir;

    private RadiusServer radiusServer;
    private RadiusClient client;

    @AfterEach
    void stop() {
        if (client != null) {
            client.close();
        }
        if (radiusServer != null) {
            radiusServer.close();
        }
    }

    private Path rules;

    private void start(Map<String, String> extra) throws Exception {
        Path users = Files.writeString(dir.resolve("users"), """
                alice      Cleartext-Password := "arctangent"
                test-carl  Cleartext-Password := "x"
                bob        Cleartext-Password := "s3cret", TOTP-Secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
                """);
        rules = Files.writeString(dir.resolve("rules-" + System.nanoTime()), """
                if NAS-Port-Type == Wireless-802.11 {
                    reply Session-Timeout := 3600
                    reply Filter-Id = "wifi-%{User-Name}"
                }
                if User-Name =~ "^test-" {
                    reject
                }
                """);
        Map<String, String> settings = new HashMap<>(Map.of(
                "auth.stores",
                "local",
                "auth.store.local.type",
                "file",
                "auth.store.local.path",
                users.toString(),
                "auth.plugins.dir",
                dir.resolve("no-plugins").toString(),
                "auth.rules",
                rules.toString(),
                "auth.rules.reload.interval",
                "100ms"));
        settings.putAll(extra);
        Config config = Config.of(settings);
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        radiusServer = RadiusServer.builder(
                        serverConfig(), AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.OPTIONAL))
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(config, auth))
                .start();
        client = RadiusClient.udp("127.0.0.1", radiusServer.authPort(), SECRET)
                .timeout(Duration.ofSeconds(3))
                .retries(0);
    }

    private Response pap(String user, String password, Integer portType, byte[] state) {
        PacketBuilder request =
                client.accessRequest().messageAuthenticator().attribute(1, user).password(password);
        if (portType != null) {
            request.uint32(61, portType);
        }
        if (state != null) {
            request.attribute(STATE, state);
        }
        return client.send(request).orElseThrow(() -> new AssertionError("no answer for " + user));
    }

    private static String code() {
        return Totp.code(TotpTest.SEED, System.currentTimeMillis() / 1000 / 30, 6);
    }

    @Test
    void rulesShapeTheAcceptByTheRequestAndRejectByTheUser() throws Exception {
        start(Map.of());
        Response wifi = pap("alice", "arctangent", WIRELESS, null);
        assertThat(wifi.isAccept()).isTrue();
        assertThat(wifi.integer(SESSION_TIMEOUT)).hasValue(3600);
        assertThat(wifi.string(FILTER_ID)).hasValue("wifi-alice");

        Response wired = pap("alice", "arctangent", null, null);
        assertThat(wired.isAccept()).isTrue();
        assertThat(wired.integer(SESSION_TIMEOUT))
                .as("the rule's condition does not hold")
                .isEmpty();

        assertThat(pap("test-carl", "x", WIRELESS, null).isReject())
                .as("the right password, rejected by a rule")
                .isTrue();
    }

    @Test
    void aChangedRulesFileIsAppliedAndABrokenOneIgnored() throws Exception {
        start(Map.of());
        Files.writeString(rules, """
                if NAS-Port-Type == Wireless-802.11 {
                    reply Filter-Id = "changed"
                }
                """);
        Files.setLastModifiedTime(rules, FileTime.fromMillis(System.currentTimeMillis() + 10_000));
        Await.until(
                Duration.ofSeconds(5),
                "the changed rules applied",
                () -> pap("alice", "arctangent", WIRELESS, null)
                        .string(FILTER_ID)
                        .orElse("")
                        .equals("changed"));
        assertThat(pap("test-carl", "x", WIRELESS, null).isAccept())
                .as("the reject rule is gone with the change")
                .isTrue();

        Files.writeString(rules, "if NAS-Port-Type == {\n");
        Files.setLastModifiedTime(rules, FileTime.fromMillis(System.currentTimeMillis() + 20_000));
        Await.until(Duration.ofSeconds(10), "the broken file seen and refused", () -> {
            pap("alice", "arctangent", WIRELESS, null); // a request makes the rules file look again
            return MetricsText.sum(radiusServer.metrics(), "radiusward_server_rules_reloads_total", "result=\"failed\"")
                    >= 1;
        });
        assertThat(pap("alice", "arctangent", WIRELESS, null).string(FILTER_ID))
                .as("a broken file keeps the rules before it")
                .hasValue("changed");
    }

    @Test
    void aTotpUserIsChallengedAfterThePasswordAndAcceptedOnceWithTheCode() throws Exception {
        start(Map.of());
        assertThat(pap("bob", "wrong", null, null).isReject())
                .as("a wrong password gets no challenge")
                .isTrue();
        Response challenge = pap("bob", "s3cret", null, null);
        assertThat(challenge.isChallenge()).isTrue();
        assertThat(challenge.string(REPLY_MESSAGE)).hasValue("Enter the code from your authenticator app");
        byte[] state = challenge.octets(STATE).orElseThrow();

        String code = code();
        assertThat(pap("bob", code, null, state).isAccept()).isTrue();

        Response again = pap("bob", "s3cret", null, null);
        assertThat(pap("bob", code, null, again.octets(STATE).orElseThrow()).isReject())
                .as("a code is accepted once")
                .isTrue();
    }

    @Test
    void aTotpCodeAfterThePasswordInAppendMode() throws Exception {
        start(Map.of("auth.totp.mode", "append"));
        assertThat(pap("bob", "s3cret" + code(), null, null).isAccept()).isTrue();
        assertThat(pap("bob", "s3cret", null, null).isReject())
                .as("without the code")
                .isTrue();
        assertThat(pap("alice", "arctangent", null, null).isAccept())
                .as("a user without TOTP-Secret is unaffected")
                .isTrue();
    }

    static ServerConfig serverConfig() {
        ServerConfig c = UdpAgentTest.config(Duration.ZERO, 1024);
        return new ServerConfig(
                c.serverId(),
                c.listenHost(),
                0,
                c.socketReceiveBuffer(),
                c.clusterMembers(),
                c.clusterBasePort(),
                c.egressHost(),
                c.profile(),
                c.pendingCapacity(),
                c.pendingTimeout(),
                c.resubmitAfter(),
                c.responseCacheTtl(),
                c.dedicatedThreads(),
                c.idleStrategy(),
                new File(dir.toFile(), "aeron-" + System.nanoTime()).getPath(),
                c.dictionaryDir(),
                c.debugResponseDelay());
    }
}

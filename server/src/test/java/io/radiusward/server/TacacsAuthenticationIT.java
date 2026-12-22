/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.common.config.Config;
import io.radiusward.eap.MsChap;
import io.radiusward.server.TacacsAgent.Counter;
import io.radiusward.tacacs.codec.AuthenReply;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsPacket;
import io.radiusward.tacacs.codec.TacacsStatus;
import io.radiusward.testing.Await;
import io.radiusward.testing.TestPki;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * TACACS+ authentication through the real RADIUS server (ADR 0070, T4): PAP, CHAP, MS-CHAPv1 and v2 and the
 * interactive ASCII login decided by the identity stores RADIUS uses, {@code enable} against its level's user, check
 * items and the reject delay; sessions per connection, their sequence numbers, aborts and timeouts.
 */
@Epic("Authentication")
@Feature("TACACS+")
@Link(name = "ADR 0070", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0070-tacacs-plus.md")
class TacacsAuthenticationIT {

    private static final String KEY = "tac_plus_key";
    private static final int SINGLE = Tacacs.FLAG_SINGLE_CONNECT;

    /** The TOTP secret of {@code bob} and {@code dave} (ADR 0053): base32 of 20 bytes. */
    private static final String TOTP_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    /** The code an authenticator app shows now for {@link #TOTP_SECRET}. */
    private static String code() {
        return Totp.code(Totp.base32(TOTP_SECRET), System.currentTimeMillis() / 1000 / 30, 6);
    }

    /** A code of the right form that is not the current one, nor its neighbours in the window. */
    private static String wrongCode() {
        long step = System.currentTimeMillis() / 1000 / 30;
        byte[] key = Totp.base32(TOTP_SECRET);
        java.util.Set<String> valid =
                java.util.Set.of(Totp.code(key, step - 1, 6), Totp.code(key, step, 6), Totp.code(key, step + 1, 6));
        for (int n = 0; ; n++) {
            String candidate = "%06d".formatted(n);
            if (!valid.contains(candidate)) {
                return candidate;
            }
        }
    }

    @TempDir
    static Path dir;

    static TestPki pki;

    private RadiusServer radiusServer;
    private TacacsAgent agent;

    @BeforeAll
    static void certificates() throws Exception {
        pki = new TestPki(dir, "tacacs-auth");
    }

    @AfterEach
    void stop() {
        if (radiusServer != null) {
            radiusServer.close();
        }
    }

    private void start(Map<String, String> extra) throws Exception {
        start(extra, null);
    }

    /** The device {@code local} at 127.0.0.1 over TLS and plain TACACS+; users from a users file, or {@code handler}. */
    private void start(Map<String, String> extra, AccessHandler handler) throws Exception {
        Path users = Files.writeString(dir.resolve("users"), """
                alice     Cleartext-Password := "arctangent"
                          Filter-Id = "staff", Session-Timeout = 3600
                bob       Cleartext-Password := "arctangent", TOTP-Secret := "%s"
                dave      Cleartext-Password := "arctangent", TOTP-Secret := "%s"
                expired   Cleartext-Password := "arctangent", Expiration := "Jan 01 2020 00:00:00"
                $enab15$  Cleartext-Password := "enable-secret"
                """.formatted(TOTP_SECRET, TOTP_SECRET));
        Map<String, String> settings = new HashMap<>(Map.ofEntries(
                Map.entry("auth.stores", "local"),
                Map.entry("auth.store.local.type", "file"),
                Map.entry("auth.store.local.path", users.toString()),
                Map.entry("auth.store.local.chap", "true"), // CHAP and MS-CHAP from the Cleartext-Password: opt-in
                Map.entry("auth.store.local.mschap", "true"),
                Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                Map.entry("tacacs.enabled", "true"),
                Map.entry("tacacs.tls.port", "0"),
                Map.entry("tacacs.plain.port", "0"),
                Map.entry("tacacs.tls.certificate", pki.serverPem.toString()),
                Map.entry("tacacs.tls.key", pki.serverKey.toString()),
                Map.entry("tacacs.tls.ca", pki.caPem.toString()),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "radius-secret"),
                Map.entry("nas.local.tacacs", "true"),
                Map.entry("nas.local.tacacs.key", KEY),
                // no cluster here: an accounting record gets ERROR once this has passed
                Map.entry("tacacs.auth.timeout", "2s")));
        settings.putAll(extra);
        Config config = Config.of(settings);
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        RadiusServer.Builder builder = RadiusServer.builder(
                        UdpAgentTest.config(
                                Duration.ZERO,
                                1024,
                                dir.resolve("aeron-" + System.nanoTime()).toString()),
                        NasRegistry.from(config))
                .auth(auth)
                .tacacs(TacacsConfig.from(config, "127.0.0.1"));
        builder = handler != null
                ? builder.handler(handler)
                : builder.handlerFactory(RadiusServer.storeHandler(config, auth));
        radiusServer = builder.start();
        agent = radiusServer.tacacsAgent();
    }

    private TacacsTestClient plain() throws Exception {
        return TacacsTestClient.plain(radiusServer.tacacsPort(false), KEY);
    }

    private TacacsTestClient tls() throws Exception {
        return TacacsTestClient.tls(
                radiusServer.tacacsPort(true), TestPki.clientContext(pki.client("nas-1"), pki.ca, "TLSv1.3"));
    }

    /** A REPLY's status, server message and flags, checked to answer {@code seq} of {@code session}. */
    private record Reply(int status, String message, int flags) {}

    private static Reply reply(byte[] packet, int session, int seq) {
        assertThat(packet).as("a reply").isNotNull();
        UnsafeBuffer b = new UnsafeBuffer(packet);
        TacacsPacket p = new TacacsPacket();
        assertThat(p.wrapReply(b, 0, packet.length, 1 << 16)).isEqualTo(TacacsStatus.OK);
        assertThat(p.type()).isEqualTo(Tacacs.TYPE_AUTHENTICATION);
        assertThat(p.sessionId()).isEqualTo(session);
        assertThat(p.sequenceNumber()).isEqualTo(seq);
        AuthenReply r = new AuthenReply();
        assertThat(r.wrap(b, p.bodyOffset(), p.bodyLength())).isEqualTo(TacacsStatus.OK);
        return new Reply(
                r.status(), b.getStringWithoutLengthAscii(r.serverMessageOffset(), r.serverMessageLength()), r.flags());
    }

    private static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] pap(TacacsTestClient device, int session, String user, String password) {
        return device.authenStart(
                session,
                SINGLE,
                1,
                Tacacs.AUTHEN_LOGIN,
                1,
                Tacacs.AUTHEN_TYPE_PAP,
                Tacacs.AUTHEN_SVC_LOGIN,
                user,
                ascii(password));
    }

    /** An interactive login of {@code user} with {@code password}: GETUSER skipped (in the START), then GETPASS. */
    private static void asciiToPassword(TacacsTestClient device, int session, String user, String password)
            throws Exception {
        device.send(device.authenStart(
                session,
                SINGLE,
                0,
                Tacacs.AUTHEN_LOGIN,
                1,
                Tacacs.AUTHEN_TYPE_ASCII,
                Tacacs.AUTHEN_SVC_LOGIN,
                user,
                null));
        assertThat(reply(device.receive(), session, 2).status()).isEqualTo(Tacacs.AUTHEN_STATUS_GETPASS);
        device.send(device.authenContinue(session, SINGLE, 0, 3, password, false));
    }

    @Test
    void anInteractiveLoginIsAskedForTheOneTimeCodeAfterTheRightPassword() throws Exception {
        start(Map.of());
        try (TacacsTestClient device = plain()) {
            asciiToPassword(device, 31, "bob", "arctangent");
            Reply asked = reply(device.receive(), 31, 4);
            assertThat(asked.status()).as("GETDATA: the challenge").isEqualTo(Tacacs.AUTHEN_STATUS_GETDATA);
            assertThat(asked.message()).isEqualTo("Enter the code from your authenticator app");
            assertThat(asked.flags() & Tacacs.REPLY_FLAG_NOECHO)
                    .as("not echoed")
                    .isNotZero();
            device.send(device.authenContinue(31, SINGLE, 0, 5, code(), false));
            assertThat(reply(device.receive(), 31, 6).status()).isEqualTo(Tacacs.AUTHEN_STATUS_PASS);

            asciiToPassword(device, 32, "dave", "arctangent");
            assertThat(reply(device.receive(), 32, 4).status()).isEqualTo(Tacacs.AUTHEN_STATUS_GETDATA);
            device.send(device.authenContinue(32, SINGLE, 0, 5, wrongCode(), false));
            assertThat(reply(device.receive(), 32, 6).status())
                    .as("a wrong code")
                    .isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);

            asciiToPassword(device, 33, "dave", "wrong");
            assertThat(reply(device.receive(), 33, 4).status())
                    .as("a wrong password is never asked for a code")
                    .isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);

            device.send(pap(device, 34, "dave", "arctangent"));
            Reply pap = reply(device.receive(), 34, 2);
            assertThat(pap.status()).as("PAP cannot be asked for more").isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);
            assertThat(pap.message())
                    .isEqualTo(
                            "this user needs a one-time code: log in interactively, or append the code to the password");
        }
        try (io.radiusward.client.TacacsClient client =
                io.radiusward.client.TacacsClient.plain("127.0.0.1", radiusServer.tacacsPort(false), KEY)) {
            assertThat(client.login("dave", "arctangent", code()).passed())
                    .as("the client answers GETDATA with the code")
                    .isTrue();
        }
        assertThat(agent.get(false, Counter.PASSED)).isEqualTo(2);
    }

    /** A TACACS+ login gets no RADIUS reply, so the authentication log names none (ADR 0058). */
    @Test
    void aTacacsLoginIsLoggedWithoutTheUsersRadiusReply() throws Exception {
        start(Map.of());
        Path log = dir.resolve("auth-log");
        radiusServer.authLog(Config.of(Map.of("auth.log.dir", log.toString())));
        try (io.radiusward.client.TacacsClient client =
                io.radiusward.client.TacacsClient.plain("127.0.0.1", radiusServer.tacacsPort(false), KEY)) {
            assertThat(client.pap("alice", "arctangent").passed()).isTrue();
        }
        String line = io.radiusward.testing.Await.value(Duration.ofSeconds(10), "alice's login in the log", () -> {
            try (java.util.stream.Stream<Path> files = Files.list(log)) {
                return files.flatMap(p -> {
                            try {
                                return Files.readAllLines(p).stream();
                            } catch (java.io.IOException e) {
                                return java.util.stream.Stream.empty();
                            }
                        })
                        .filter(l -> l.contains("\"user\":\"alice\"") && l.contains("\"result\":\"accept\""))
                        .findFirst()
                        .orElse(null);
            } catch (java.io.IOException e) {
                return null;
            }
        });
        assertThat(line)
                .contains("\"protocol\":\"tacacs\"", "\"store\":\"local\"")
                .as("Filter-Id and Session-Timeout are RADIUS replies: a TACACS+ device never got them")
                .doesNotContain("replySummary");
    }

    @Test
    void inAppendModeAPapLoginCarriesTheCodeAfterThePassword() throws Exception {
        start(Map.of("auth.totp.mode", "append"));
        try (TacacsTestClient device = plain()) {
            device.send(pap(device, 41, "bob", "arctangent" + code()));
            assertThat(reply(device.receive(), 41, 2).status()).isEqualTo(Tacacs.AUTHEN_STATUS_PASS);
            device.send(pap(device, 42, "dave", "arctangent" + wrongCode()));
            assertThat(reply(device.receive(), 42, 2).status()).isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);
            device.send(pap(device, 43, "dave", "arctangent"));
            assertThat(reply(device.receive(), 43, 2).status())
                    .as("no code after the password")
                    .isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);
        }
    }

    @Test
    void papPassesTheRightPasswordAndFailsAWrongOneAfterTheRejectDelay() throws Exception {
        start(Map.of());
        radiusServer.rejectDelay(Duration.ofMillis(400));
        try (TacacsTestClient device = plain()) {
            device.send(pap(device, 1, "alice", "arctangent"));
            assertThat(reply(device.receive(), 1, 2).status()).isEqualTo(Tacacs.AUTHEN_STATUS_PASS);
            long before = System.nanoTime();
            device.send(pap(device, 2, "alice", "wrong"));
            assertThat(reply(device.receive(), 2, 2).status()).isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);
            assertThat(Duration.ofNanos(System.nanoTime() - before))
                    .as("the reject delay")
                    .isGreaterThan(Duration.ofMillis(350));
            device.send(pap(device, 3, "nobody", "arctangent"));
            assertThat(reply(device.receive(), 3, 2).status()).isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);
            device.send(pap(device, 4, "expired", "arctangent"));
            assertThat(reply(device.receive(), 4, 2).status())
                    .as("check items apply")
                    .isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);
        }
        assertThat(agent.get(false, Counter.LOGINS)).isEqualTo(4);
        assertThat(agent.get(false, Counter.PASSED)).isEqualTo(1);
        assertThat(agent.get(false, Counter.FAILED)).isEqualTo(3);
        assertThat(radiusServer.metrics())
                .as("decided as Access-Requests")
                .contains("radiusward_server_access_requests_total{server=\"1\",result=\"accepted\"} 1");
    }

    @Test
    void chapAndBothMsChapsAreVerifiedAgainstTheCleartextPassword() throws Exception {
        start(Map.of());
        try (TacacsTestClient device = tls()) {
            byte[] challenge = ascii("0123456789abcdef");
            java.security.MessageDigest md5 = java.security.MessageDigest.getInstance("MD5");
            md5.update((byte) 9);
            md5.update(ascii("arctangent"));
            md5.update(challenge);
            byte[] chap = concat(new byte[] {9}, challenge, md5.digest());
            device.send(device.authenStart(
                    11,
                    SINGLE,
                    1,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_CHAP,
                    Tacacs.AUTHEN_SVC_PPP,
                    "alice",
                    chap));
            assertThat(reply(device.receive(), 11, 2).status()).isEqualTo(Tacacs.AUTHEN_STATUS_PASS);

            byte[] ntHash = MsChap.ntHash("arctangent");
            byte[] v1challenge = ascii("12345678");
            byte[] v1response = concat(new byte[24], MsChap.challengeResponse(v1challenge, ntHash), new byte[] {1});
            device.send(device.authenStart(
                    12,
                    SINGLE,
                    1,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_MSCHAP,
                    Tacacs.AUTHEN_SVC_PPP,
                    "alice",
                    concat(new byte[] {3}, v1challenge, v1response)));
            assertThat(reply(device.receive(), 12, 2).status()).isEqualTo(Tacacs.AUTHEN_STATUS_PASS);

            byte[] authenticatorChallenge = ascii("authenticator-ch");
            byte[] peerChallenge = ascii("peer-challenge-1");
            byte[] nt = MsChap.ntResponse(authenticatorChallenge, peerChallenge, ascii("alice"), ntHash);
            byte[] v2response = concat(peerChallenge, new byte[8], nt, new byte[] {0});
            device.send(device.authenStart(
                    13,
                    SINGLE,
                    1,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_MSCHAPV2,
                    Tacacs.AUTHEN_SVC_PPP,
                    "alice",
                    concat(new byte[] {4}, authenticatorChallenge, v2response)));
            assertThat(reply(device.receive(), 13, 2).status()).isEqualTo(Tacacs.AUTHEN_STATUS_PASS);

            byte[] wrong = MsChap.ntResponse(authenticatorChallenge, peerChallenge, ascii("alice"), MsChap.ntHash("x"));
            device.send(device.authenStart(
                    14,
                    SINGLE,
                    1,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_MSCHAPV2,
                    Tacacs.AUTHEN_SVC_PPP,
                    "alice",
                    concat(new byte[] {4}, authenticatorChallenge, peerChallenge, new byte[8], wrong, new byte[] {0})));
            assertThat(reply(device.receive(), 14, 2).status()).isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);
        }
    }

    @Test
    void anAsciiLoginAsksForTheUserAndThePassword() throws Exception {
        start(Map.of());
        try (TacacsTestClient device = plain()) {
            device.send(device.authenStart(
                    21,
                    SINGLE,
                    0,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_ASCII,
                    Tacacs.AUTHEN_SVC_LOGIN,
                    "",
                    null));
            Reply user = reply(device.receive(), 21, 2);
            assertThat(user.status()).isEqualTo(Tacacs.AUTHEN_STATUS_GETUSER);
            assertThat(user.message()).isEqualTo("Username: ");
            device.send(device.authenContinue(21, SINGLE, 0, 3, "alice", false));
            Reply password = reply(device.receive(), 21, 4);
            assertThat(password.status()).isEqualTo(Tacacs.AUTHEN_STATUS_GETPASS);
            assertThat(password.flags() & Tacacs.REPLY_FLAG_NOECHO)
                    .as("not echoed")
                    .isNotZero();
            device.send(device.authenContinue(21, SINGLE, 0, 5, "arctangent", false));
            assertThat(reply(device.receive(), 21, 6).status()).isEqualTo(Tacacs.AUTHEN_STATUS_PASS);

            device.send(device.authenStart( // the user in the START: straight to the password
                    22,
                    SINGLE,
                    0,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_ASCII,
                    Tacacs.AUTHEN_SVC_LOGIN,
                    "alice",
                    null));
            assertThat(reply(device.receive(), 22, 2).status()).isEqualTo(Tacacs.AUTHEN_STATUS_GETPASS);
            device.send(device.authenContinue(22, SINGLE, 0, 3, "wrong", false));
            assertThat(reply(device.receive(), 22, 4).status()).isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);

            device.send(device.authenStart(
                    23,
                    SINGLE,
                    0,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_ASCII,
                    Tacacs.AUTHEN_SVC_LOGIN,
                    "",
                    null));
            reply(device.receive(), 23, 2);
            device.send(device.authenContinue(23, SINGLE, 0, 3, "", false));
            Reply none = reply(device.receive(), 23, 4);
            assertThat(none.status()).isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);
            assertThat(none.message()).isEqualTo("no user name");
        }
        assertThat(agent.get(false, Counter.PROMPTS)).isEqualTo(4);
    }

    @Test
    void enableIsCheckedAgainstTheLevelsUser() throws Exception {
        start(Map.of());
        try (TacacsTestClient device = tls()) {
            device.send(device.authenStart(
                    31,
                    SINGLE,
                    0,
                    Tacacs.AUTHEN_LOGIN,
                    15,
                    Tacacs.AUTHEN_TYPE_ASCII,
                    Tacacs.AUTHEN_SVC_ENABLE,
                    "alice",
                    null));
            assertThat(reply(device.receive(), 31, 2).status())
                    .as("no user name asked: the level's credential")
                    .isEqualTo(Tacacs.AUTHEN_STATUS_GETPASS);
            device.send(device.authenContinue(31, SINGLE, 0, 3, "enable-secret", false));
            assertThat(reply(device.receive(), 31, 4).status()).isEqualTo(Tacacs.AUTHEN_STATUS_PASS);

            device.send(device.authenStart(
                    32,
                    SINGLE,
                    1,
                    Tacacs.AUTHEN_LOGIN,
                    15,
                    Tacacs.AUTHEN_TYPE_PAP,
                    Tacacs.AUTHEN_SVC_ENABLE,
                    "alice",
                    ascii("arctangent")));
            assertThat(reply(device.receive(), 32, 2).status())
                    .as("alice's own password is not the enable password")
                    .isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);

            device.send(device.authenStart(
                    33,
                    SINGLE,
                    0,
                    Tacacs.AUTHEN_LOGIN,
                    7,
                    Tacacs.AUTHEN_TYPE_ASCII,
                    Tacacs.AUTHEN_SVC_ENABLE,
                    "alice",
                    null));
            reply(device.receive(), 33, 2);
            device.send(device.authenContinue(33, SINGLE, 0, 3, "enable-secret", false));
            assertThat(reply(device.receive(), 33, 4).status())
                    .as("no $enab7$ user")
                    .isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);
        }
    }

    @Test
    void optionsNotSupportedFailAndAnAbortEndsTheSession() throws Exception {
        start(Map.of());
        try (TacacsTestClient device = plain()) {
            device.send(device.authenStart(
                    41,
                    SINGLE,
                    0,
                    Tacacs.AUTHEN_CHPASS,
                    1,
                    Tacacs.AUTHEN_TYPE_ASCII,
                    Tacacs.AUTHEN_SVC_LOGIN,
                    "alice",
                    null));
            Reply chpass = reply(device.receive(), 41, 2);
            assertThat(chpass.status()).as("RFC 8907 §5.4.2").isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);
            assertThat(chpass.message()).isEqualTo("not supported");

            device.send(device.authenStart(
                    42,
                    SINGLE,
                    0,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_ASCII,
                    Tacacs.AUTHEN_SVC_LOGIN,
                    "alice",
                    null));
            reply(device.receive(), 42, 2);
            device.send(device.authenContinue(42, SINGLE, 0, 3, "", true));
            device.send(pap(device, 43, "alice", "arctangent")); // the connection goes on
            assertThat(reply(device.receive(), 43, 2).status())
                    .as("the aborted session unanswered")
                    .isEqualTo(Tacacs.AUTHEN_STATUS_PASS);
            device.send(device.authenContinue(42, SINGLE, 0, 5, "late", false));
            assertThat(reply(device.receive(), 42, 6).status())
                    .as("a session that has ended")
                    .isEqualTo(Tacacs.AUTHEN_STATUS_ERROR);

            device.send(device.authenStart(
                    44,
                    SINGLE,
                    0,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_PAP,
                    Tacacs.AUTHEN_SVC_LOGIN,
                    "alice",
                    ascii("arctangent")));
            Reply wrongVersion = reply(device.receive(), 44, 2);
            assertThat(wrongVersion.status()).as("PAP needs minor version 1").isEqualTo(Tacacs.AUTHEN_STATUS_ERROR);
            assertThat(wrongVersion.message())
                    .as("the device is told why")
                    .isEqualTo("PAP, CHAP and MS-CHAP logins need TACACS+ minor version 1 (RFC 8907 section 5.4.2)");

            device.send(device.authenStart(
                    45,
                    SINGLE,
                    1,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_ASCII,
                    Tacacs.AUTHEN_SVC_LOGIN,
                    "alice",
                    new byte[0]));
            Reply asciiWrongVersion = reply(device.receive(), 45, 2);
            assertThat(asciiWrongVersion.status()).isEqualTo(Tacacs.AUTHEN_STATUS_ERROR);
            assertThat(asciiWrongVersion.message())
                    .isEqualTo("ASCII logins need TACACS+ minor version 0 (RFC 8907 section 5.4.2)");
        }
        assertThat(agent.get(false, Counter.NOT_SUPPORTED)).isEqualTo(1);
        assertThat(agent.get(false, Counter.ABORTED)).isEqualTo(1);
        assertThat(agent.get(false, Counter.BAD_VERSION)).isEqualTo(2);
    }

    @Test
    void aContinueOutOfSequenceEndsTheSessionWithAnError() throws Exception {
        start(Map.of());
        try (TacacsTestClient device = plain()) {
            device.send(device.authenStart(
                    51,
                    SINGLE,
                    0,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_ASCII,
                    Tacacs.AUTHEN_SVC_LOGIN,
                    "alice",
                    null));
            reply(device.receive(), 51, 2);
            device.send(device.authenContinue(51, SINGLE, 0, 5, "arctangent", false)); // 3 was due
            assertThat(reply(device.receive(), 51, 6).status()).isEqualTo(Tacacs.AUTHEN_STATUS_ERROR);
            device.send(device.authenContinue(51, SINGLE, 0, 3, "arctangent", false));
            assertThat(reply(device.receive(), 51, 4).status())
                    .as("the session is gone")
                    .isEqualTo(Tacacs.AUTHEN_STATUS_ERROR);
        }
        assertThat(agent.get(false, Counter.BAD_SEQUENCE)).isEqualTo(2);
    }

    @Test
    void withoutSingleConnectionModeTheConnectionClosesAfterTheLogin() throws Exception {
        start(Map.of());
        try (TacacsTestClient device = plain()) {
            device.send(device.authenStart(
                    61,
                    0,
                    0,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_ASCII,
                    Tacacs.AUTHEN_SVC_LOGIN,
                    "alice",
                    null));
            reply(device.receive(), 61, 2);
            assertThat(device.closedByServer())
                    .as("open while the login goes on")
                    .isFalse();
            device.send(device.authenContinue(61, 0, 0, 3, "arctangent", false));
            assertThat(reply(device.receive(), 61, 4).status()).isEqualTo(Tacacs.AUTHEN_STATUS_PASS);
            assertThat(device.closedByServer()).isTrue();
        }
    }

    @Test
    void sessionsPerConnectionAreLimited() throws Exception {
        start(Map.of("tacacs.sessions.per.connection", "1"));
        try (TacacsTestClient device = plain()) {
            device.send(device.authenStart(
                    71,
                    SINGLE,
                    0,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_ASCII,
                    Tacacs.AUTHEN_SVC_LOGIN,
                    "alice",
                    null));
            reply(device.receive(), 71, 2);
            device.send(pap(device, 72, "alice", "arctangent"));
            Reply refused = reply(device.receive(), 72, 2);
            assertThat(refused.status()).isEqualTo(Tacacs.AUTHEN_STATUS_ERROR);
            assertThat(refused.message()).isEqualTo("too many sessions on this connection");
            device.send(device.authenContinue(71, SINGLE, 0, 3, "arctangent", false));
            assertThat(reply(device.receive(), 71, 4).status()).isEqualTo(Tacacs.AUTHEN_STATUS_PASS);
        }
        assertThat(agent.get(false, Counter.SESSIONS_REFUSED)).isEqualTo(1);
    }

    @Test
    void aLoginTheWorkersDoNotDecideInTimeGetsAnError() throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        AccessHandler stuck = context -> {
            try {
                release.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return AccessHandler.ACCEPT;
        };
        start(Map.of("tacacs.auth.timeout", "300ms"), stuck);
        try (TacacsTestClient device = plain()) {
            device.send(pap(device, 81, "alice", "arctangent"));
            Reply error = reply(device.receive(), 81, 2);
            assertThat(error.status()).isEqualTo(Tacacs.AUTHEN_STATUS_ERROR);
            assertThat(error.message()).isEqualTo("no answer from the identity stores");
            release.countDown();
            Await.until(Duration.ofSeconds(5), "the late answer let go", () -> agent.staleReplies() == 1);
            device.send(pap(device, 82, "alice", "arctangent"));
            assertThat(reply(device.receive(), 82, 2).status()).isEqualTo(Tacacs.AUTHEN_STATUS_PASS);
        }
        assertThat(agent.get(false, Counter.AUTH_TIMEOUTS)).isEqualTo(1);
    }

    @Test
    void aUserWhoStopsTypingEndsTheSession() throws Exception {
        start(Map.of("tacacs.session.timeout", "300ms"));
        try (TacacsTestClient device = plain()) {
            device.send(device.authenStart(
                    91,
                    SINGLE,
                    0,
                    Tacacs.AUTHEN_LOGIN,
                    1,
                    Tacacs.AUTHEN_TYPE_ASCII,
                    Tacacs.AUTHEN_SVC_LOGIN,
                    "alice",
                    null));
            reply(device.receive(), 91, 2);
            Await.until(
                    Duration.ofSeconds(5), "the session ended", () -> agent.get(false, Counter.SESSION_TIMEOUTS) == 1);
            device.send(device.authenContinue(91, SINGLE, 0, 3, "arctangent", false));
            assertThat(reply(device.receive(), 91, 4).status()).isEqualTo(Tacacs.AUTHEN_STATUS_ERROR);
        }
    }

    /** {@code TacacsClient} of radiusward-client: every login method, over plain TACACS+ and TLS. */
    @Test
    void theClientLogsInWithEveryMethodOverBothTransports() throws Exception {
        start(Map.of());
        try (io.radiusward.client.TacacsClient plain =
                        io.radiusward.client.TacacsClient.plain("127.0.0.1", radiusServer.tacacsPort(false), KEY);
                io.radiusward.client.TacacsClient tls = io.radiusward.client.TacacsClient.tls(
                        "127.0.0.1",
                        radiusServer.tacacsPort(true),
                        TestPki.clientContext(pki.client("nas-1"), pki.ca, "TLSv1.3"))) {
            for (io.radiusward.client.TacacsClient client : java.util.List.of(plain, tls)) {
                client.line("vty0", "198.51.100.7").timeout(Duration.ofSeconds(5));
                assertThat(client.pap("alice", "arctangent").passed()).isTrue();
                assertThat(client.chap("alice", "arctangent").passed()).isTrue();
                assertThat(client.msChap("alice", "arctangent").passed()).isTrue();
                assertThat(client.msChapV2("alice", "arctangent").passed()).isTrue();
                assertThat(client.login("alice", "arctangent").passed()).isTrue();
                assertThat(client.login("", "arctangent").passed())
                        .as("no user")
                        .isFalse();
                assertThat(client.enable("alice", 15, "enable-secret").passed()).isTrue();
                io.radiusward.client.TacacsClient.Reply wrong = client.pap("alice", "wrong");
                assertThat(wrong.passed()).isFalse();
                assertThat(wrong.status()).isEqualTo(Tacacs.AUTHEN_STATUS_FAIL);
                io.radiusward.client.TacacsClient.Reply author = client.authorize("alice", "service=shell");
                assertThat(author.type()).isEqualTo(Tacacs.TYPE_AUTHORIZATION);
                assertThat(author.passed()).as("authorization: the next step").isFalse();
                assertThat(author.arguments()).isEmpty();
                io.radiusward.client.TacacsClient.Reply acct =
                        client.account(Tacacs.ACCT_FLAG_START, "alice", "task_id=1");
                assertThat(acct.type()).isEqualTo(Tacacs.TYPE_ACCOUNTING);
                assertThat(acct.passed()).isFalse();
            }
        }
        assertThat(agent.get(false, Counter.SINGLE_CONNECT))
                .as("one connection for every session")
                .isEqualTo(1);
    }

    @Test
    void theClientConnectsAgainWhenTheServerDoesNotKeepTheConnection() throws Exception {
        start(Map.of("tacacs.single.connect", "false"));
        try (io.radiusward.client.TacacsClient client =
                io.radiusward.client.TacacsClient.plain("127.0.0.1", radiusServer.tacacsPort(false), KEY)) {
            assertThat(client.pap("alice", "arctangent").passed()).isTrue();
            assertThat(client.login("alice", "arctangent").passed()).isTrue();
            assertThat(client.pap("alice", "wrong").passed()).isFalse();
        }
        assertThat(agent.get(false, Counter.CONNECTIONS_ACCEPTED)).isEqualTo(3);
    }

    @Test
    void aClientWithTheWrongKeyGetsNoAnswer() throws Exception {
        start(Map.of());
        try (io.radiusward.client.TacacsClient client =
                io.radiusward.client.TacacsClient.plain("127.0.0.1", radiusServer.tacacsPort(false), "another-key")) {
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> client.pap("alice", "arctangent"))
                    .isInstanceOf(java.io.IOException.class)
                    .hasMessageContaining("closed");
        }
    }

    private static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += p.length;
        }
        byte[] all = new byte[n];
        int at = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, all, at, p.length);
            at += p.length;
        }
        return all;
    }
}

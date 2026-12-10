/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.server.RadiusServer;
import io.radiusward.server.TacacsTestServer;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.testing.TestPki;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code radclient tacacs}: logins, authorization and accounting requests against a RADIUS server with TACACS+. */
class TacacsCommandTest {

    @TempDir
    static Path dir;

    private static TestPki pki;
    private static RadiusServer server;
    private static Path cert;
    private static Path key;

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    @BeforeAll
    static void start() throws Exception {
        pki = new TestPki(dir, "radclient-tacacs");
        TestPki.Issued device = pki.client("router-1");
        cert = TestPki.writeChain(dir.resolve("device.pem"), device);
        key = TestPki.writeKey(dir.resolve("device.key"), device);
        server = TacacsTestServer.start(dir, pki, "alice", "arctangent", "tac_plus_key");
    }

    @AfterAll
    static void stop() {
        if (server != null) {
            server.close();
        }
    }

    private int run(String... args) {
        return new RadClient(
                        new PrintStream(out, true, StandardCharsets.UTF_8),
                        new PrintStream(err, true, StandardCharsets.UTF_8))
                .run(args);
    }

    private String[] plain(String... rest) {
        String[] head = {"tacacs", rest[0], "--server", "127.0.0.1:" + server.tacacsPort(false), "--key", "tac_plus_key"
        };
        return concat(head, java.util.Arrays.copyOfRange(rest, 1, rest.length));
    }

    private static String[] concat(String[] a, String[] b) {
        String[] all = java.util.Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, all, a.length, b.length);
        return all;
    }

    @Test
    void everyLoginMethodPassesWithTheRightPassword() {
        for (String method : new String[] {"pap", "chap", "mschap", "mschapv2", "ascii"}) {
            out.reset();
            assertThat(run(plain("login", "--user", "alice", "--password", "arctangent", "--method", method)))
                    .as(method)
                    .isEqualTo(RadClient.EXIT_OK);
            assertThat(out.toString(StandardCharsets.UTF_8)).startsWith("PASS");
        }
        out.reset();
        assertThat(run(plain("login", "--user", "alice", "--password", "wrong")))
                .isEqualTo(RadClient.EXIT_NOT_ACCEPTED);
        assertThat(out.toString(StandardCharsets.UTF_8)).startsWith("FAIL");
    }

    @Test
    void overTlsWithTheDevicesCertificate() {
        assertThat(run(
                        "tacacs",
                        "login",
                        "--server",
                        "127.0.0.1:" + server.tacacsPort(true),
                        "--tls-ca",
                        pki.caPem.toString(),
                        "--tls-cert",
                        cert.toString(),
                        "--tls-key",
                        key.toString(),
                        "--user",
                        "alice",
                        "--password",
                        "arctangent"))
                .isEqualTo(RadClient.EXIT_OK);
    }

    @Test
    void enableAuthorizationAndAccountingAreAnsweredAsTheServerDecides() {
        assertThat(run(plain("login", "--user", "alice", "--password", "x", "--enable", "15")))
                .as("no $enab15$ user")
                .isEqualTo(RadClient.EXIT_NOT_ACCEPTED);
        out.reset();
        assertThat(run(plain("author", "--user", "alice", "--arg", "service=shell", "--arg", "cmd=show")))
                .isEqualTo(RadClient.EXIT_NOT_ACCEPTED);
        assertThat(out.toString(StandardCharsets.UTF_8)).startsWith("ERROR (TACACS+ authorization is not available)");
        out.reset();
        assertThat(run(plain("acct", "--user", "alice", "--acct", "stop", "--arg", "task_id=1")))
                .isEqualTo(RadClient.EXIT_NOT_ACCEPTED);
        assertThat(out.toString(StandardCharsets.UTF_8)).startsWith("ERROR");
    }

    @Test
    void usageErrors() {
        assertThat(run("tacacs", "login", "--server", "127.0.0.1", "--user", "alice", "--password", "p"))
                .as("neither --key nor --tls-ca")
                .isEqualTo(RadClient.EXIT_USAGE);
        assertThat(run(plain("login", "--user", "alice", "--password", "p", "--method", "eap")))
                .isEqualTo(RadClient.EXIT_USAGE);
        assertThat(run(plain("acct", "--user", "alice", "--acct", "update"))).isEqualTo(RadClient.EXIT_USAGE);
        assertThat(run(plain("ping", "--user", "alice"))).isEqualTo(RadClient.EXIT_USAGE);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("tacacs: unknown action ping");
    }

    @Test
    void statusesHaveTheirRfcNames() {
        assertThat(TacacsCommand.status(Tacacs.TYPE_AUTHENTICATION, Tacacs.AUTHEN_STATUS_RESTART))
                .isEqualTo("RESTART");
        assertThat(TacacsCommand.status(Tacacs.TYPE_AUTHENTICATION, Tacacs.AUTHEN_STATUS_FOLLOW))
                .isEqualTo("FOLLOW");
        assertThat(TacacsCommand.status(Tacacs.TYPE_AUTHENTICATION, 99)).isEqualTo("status 99");
        assertThat(TacacsCommand.status(Tacacs.TYPE_AUTHORIZATION, Tacacs.AUTHOR_STATUS_PASS_ADD))
                .isEqualTo("PASS_ADD");
        assertThat(TacacsCommand.status(Tacacs.TYPE_AUTHORIZATION, Tacacs.AUTHOR_STATUS_PASS_REPL))
                .isEqualTo("PASS_REPL");
        assertThat(TacacsCommand.status(Tacacs.TYPE_AUTHORIZATION, Tacacs.AUTHOR_STATUS_FAIL))
                .isEqualTo("FAIL");
        assertThat(TacacsCommand.status(Tacacs.TYPE_AUTHORIZATION, 99)).isEqualTo("status 99");
        assertThat(TacacsCommand.status(Tacacs.TYPE_ACCOUNTING, Tacacs.ACCT_STATUS_SUCCESS))
                .isEqualTo("SUCCESS");
        assertThat(TacacsCommand.status(Tacacs.TYPE_ACCOUNTING, 99)).isEqualTo("status 99");
        assertThat(TacacsCommand.acctFlags("watchdog")).isEqualTo(Tacacs.ACCT_FLAG_WATCHDOG);
    }
}

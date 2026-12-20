/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.server.EapTestServer;
import io.radiusward.server.RadiusServer;
import io.radiusward.testing.TestPki;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code radclient load} with EAP logins: the TLS-based methods against a RADIUS server, with and without resumption. */
class EapLoadTest {

    private static final Pattern SUMMARY = Pattern.compile(
            "eap: started (\\d+), accepted (\\d+), rejected (\\d+), failed (\\d+) in [\\d.]+s \\((\\d+) logins/s,"
                    + " (\\d+) resumed, (\\d+) rounds on average\\)");

    @TempDir
    static Path dir;

    private static TestPki pki;
    private static RadiusServer server;
    private static Path cert;
    private static Path key;

    @BeforeAll
    static void start() throws Exception {
        pki = new TestPki(dir, "eap-load");
        TestPki.Issued client = pki.client("device.load.test");
        cert = pem(
                dir.resolve("client.pem"), "CERTIFICATE", client.certificate().getEncoded());
        key = pem(
                dir.resolve("client.key"),
                "PRIVATE KEY",
                client.keys().getPrivate().getEncoded());
        server = EapTestServer.start(dir, pki, "load", "load");
    }

    @AfterAll
    static void stop() throws Exception {
        if (server != null) {
            server.close();
        }
    }

    private static Path pem(Path file, String type, byte[] der) throws Exception {
        String body = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(der);
        return Files.writeString(file, "-----BEGIN " + type + "-----\n" + body + "\n-----END " + type + "-----\n");
    }

    private record Run(
            int exit, String out, long started, long accepted, long rejected, long failed, long resumed, long rounds) {}

    private static Run load(String methods, String... extra) {
        List<String> args = new ArrayList<>(List.of(
                "load",
                "--server",
                "127.0.0.1:" + server.authPort(), // no accounting (--sessions 0) goes there
                "--auth-server",
                "127.0.0.1:" + server.authPort(),
                "--secret",
                "testing123",
                "--sessions",
                "0",
                "--duration",
                "2s",
                "--access-rate",
                "40",
                "--auth-methods",
                methods,
                "--tls-ca",
                pki.caPem.toString(),
                "--tls-cert",
                cert.toString(),
                "--tls-key",
                key.toString(),
                "--eap-threads",
                "4",
                "--timeout",
                "2s"));
        args.addAll(List.of(extra));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        int exit = new RadClient(
                        new PrintStream(out, true, StandardCharsets.UTF_8),
                        new PrintStream(err, true, StandardCharsets.UTF_8))
                .run(args.toArray(String[]::new));
        String text = out.toString(StandardCharsets.UTF_8) + err.toString(StandardCharsets.UTF_8);
        Matcher m = SUMMARY.matcher(text);
        assertThat(m.find()).as(text).isTrue();
        return new Run(
                exit,
                text,
                Long.parseLong(m.group(1)),
                Long.parseLong(m.group(2)),
                Long.parseLong(m.group(3)),
                Long.parseLong(m.group(4)),
                Long.parseLong(m.group(6)),
                Long.parseLong(m.group(7)));
    }

    @Test
    void everyTlsBasedMethodLogsIn() {
        Run r = load("eap-tls,peap,ttls,teap");
        assertThat(r.accepted()).as(r.out()).isGreaterThanOrEqualTo(40); // about 80 in 2 s
        assertThat(r.accepted()).as(r.out()).isEqualTo(r.started());
        assertThat(r.rejected()).as(r.out()).isZero();
        assertThat(r.failed()).as(r.out()).isZero();
        assertThat(r.exit()).isZero();
        assertThat(r.resumed())
                .as("no --eap-resume: every login a full handshake")
                .isZero();
    }

    /** The RADIUS server's TLS resumptions so far ({@code radiusward_server_eap_tls_resumptions_total}). */
    private static long resumptions() {
        return server.metrics()
                .lines()
                .filter(l -> l.startsWith("radiusward_server_eap_tls_resumptions_total"))
                .mapToLong(l -> (long) Double.parseDouble(l.substring(l.lastIndexOf(' ') + 1)))
                .sum();
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"eap-tls", "peap", "ttls", "teap"})
    void resumedLoginsResumeTheirSessions(String method) {
        long before = resumptions();
        Run full = load(method);
        assertThat(resumptions()).as("full handshakes: nothing resumed").isEqualTo(before);
        Run resumed = load(method, "--eap-resume");
        assertThat(resumed.accepted()).as(resumed.out()).isEqualTo(resumed.started());
        assertThat(full.resumed()).isZero();
        assertThat(resumed.resumed())
                .as("all but each thread's first login resume its session: %s", resumed.out())
                .isGreaterThanOrEqualTo(resumed.accepted() - 4);
        assertThat(resumptions() - before)
                .as("the RADIUS server counts the same resumptions the load reports: %s", resumed.out())
                .isEqualTo(resumed.resumed());
        if (method.equals("peap")) {
            assertThat(resumed.rounds())
                    .as("a resumed PEAP login also skips its inner method: %s / %s", full.out(), resumed.out())
                    .isLessThan(full.rounds());
        }
    }

    @Test
    void settingsCompareTheSecretByContentAndNeverPrintIt() {
        java.util.function.Function<byte[], EapLoad.Settings> settings = secret -> new EapLoad.Settings(
                List.of(new java.net.InetSocketAddress("127.0.0.1", 1812)),
                secret,
                List.of("load"),
                "load",
                List.of(EapLoad.Method.PEAP),
                10,
                java.time.Duration.ofSeconds(1),
                java.time.Duration.ofSeconds(1),
                0,
                2,
                false,
                null,
                "load");
        EapLoad.Settings a = settings.apply("testing123".getBytes(StandardCharsets.US_ASCII));
        EapLoad.Settings b = settings.apply("testing123".getBytes(StandardCharsets.US_ASCII));
        assertThat(a).isEqualTo(b).hasSameHashCodeAs(b);
        assertThat(a).isNotEqualTo(settings.apply("other".getBytes(StandardCharsets.US_ASCII)));
        assertThat(a.toString()).contains("PEAP").doesNotContain("testing123").doesNotContain("[B@");
    }

    @Test
    void theOptionsAreChecked() {
        RadClient radclient = new RadClient(
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8),
                new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
        assertThat(radclient.run(new String[] {
                    "load",
                    "--server",
                    "127.0.0.1:1",
                    "--secret",
                    "s",
                    "--access-rate",
                    "1",
                    "--auth-methods",
                    "peap,pap",
                    "--tls-ca",
                    pki.caPem.toString()
                }))
                .as("EAP and other methods mixed")
                .isEqualTo(64);
        assertThat(radclient.run(new String[] {
                    "load", "--server", "127.0.0.1:1", "--secret", "s", "--access-rate", "1", "--auth-methods", "peap"
                }))
                .as("no --tls-ca")
                .isEqualTo(64);
        assertThat(radclient.run(new String[] {
                    "load",
                    "--server",
                    "127.0.0.1:1",
                    "--secret",
                    "s",
                    "--access-rate",
                    "1",
                    "--auth-methods",
                    "eap-tls",
                    "--tls-ca",
                    pki.caPem.toString()
                }))
                .as("eap-tls without a client certificate")
                .isEqualTo(64);
        assertThatThrownBy(() -> EapLoad.Method.valueOf("PAP")).isInstanceOf(IllegalArgumentException.class);
        assertThat(EapLoad.Method.parse(" PEAP ")).isEqualTo(EapLoad.Method.PEAP);
        assertThat(EapLoad.Method.parse("pap")).isNull();
    }

    @Test
    void theSpreadTellsSlowLoginsAtTheStartFromOnesThatWaitedForAResend() {
        // latencies and when each login began, in microseconds; timeout 3 s
        long[] latencies = {9_000, 12_000, 2_400_000, 700_000, 3_050_000, 8_000, 10_000, 11_000, 9_500, 10_500};
        long[] starts = {
            100_000,
            200_000,
            1_000_000,
            30_000_000,
            40_000_000,
            41_000_000,
            42_000_000,
            43_000_000,
            44_000_000,
            45_000_000
        };
        EapLoad.Spread s = EapLoad.Spread.of(latencies, starts, 3_000_000);
        assertThat(s.slow()).isEqualTo(3); // 2.4 s, 0.7 s, 3.05 s
        assertThat(s.slowEarly()).isEqualTo(1); // the 2.4 s one began at 1 s
        assertThat(s.slowResent()).isEqualTo(1); // only 3.05 s reached the timeout
        assertThat(s.maxMicros()).isEqualTo(3_050_000);
        assertThat(s.p90Micros()).isEqualTo(2_400_000);
        assertThat(s.p999Micros()).isEqualTo(3_050_000);
        assertThat(EapLoad.Spread.steadyCount(starts))
                .as("started after the first 10 s")
                .isEqualTo(7);
        assertThat(EapLoad.Spread.steadyP99(latencies, starts))
                .as("the 2.4 s login at the start is left out; the 3.05 s one later is not")
                .isEqualTo(3_050_000);
        assertThat(EapLoad.Spread.steadyP99(new long[] {2_400_000}, new long[] {1_000_000}))
                .as("none after the first 10 s")
                .isZero();
        EapLoad.Spread none = EapLoad.Spread.of(new long[0], new long[0], 3_000_000);
        assertThat(none.slow()).isZero();
        assertThat(none.maxMicros()).isZero();
    }

    @Test
    void aRunPrintsTheSpreadOfItsLatencies() {
        Run r = load("peap");
        assertThat(r.out())
                .containsPattern(
                        "eap: latency p90 [\\d.]+ ms, p99\\.9 [\\d.]+ ms, max [\\d.]+ ms; over 500 ms \\d+ \\(\\d+ in the first 10 s,"
                                + " \\d+ waited for a resend\\)")
                .containsPattern("eap: after the first 10 s: p99 [\\d.]+ ms over \\d+ logins");
    }
}

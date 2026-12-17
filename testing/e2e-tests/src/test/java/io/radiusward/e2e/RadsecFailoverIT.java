/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.client.RadiusClient;
import io.radiusward.protocol.SessionStatus;
import io.radiusward.testing.Await;
import io.radiusward.testing.Ports;
import io.radiusward.testing.TestPki;
import io.radiusward.tools.admin.AdminClient;
import io.radiusward.tools.radclient.LoadGenerator;
import io.radiusward.tools.radclient.Transport;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * RadSec (RFC 6614) when a RADIUS server dies: NAS devices hold long-lived TLS connections to both RADIUS servers; one
 * is killed with -9 under load, its connections break, and the requests waiting on them are sent again through the
 * other server, as a NAS does. Nothing acknowledged is lost, and the replicated state holds every session's last
 * acknowledged event: what the killed server had committed comes back as a duplicate, never twice.
 */
@Epic("Cluster")
@Feature("RADIUS server failover")
@Link(name = "ADR 0034", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0034-radsec.md")
class RadsecFailoverIT extends E2eTestBase {

    private final Map<String, Integer> radsecPorts = new HashMap<>();
    private TestPki pki;

    @Override
    void configure(ProcessCluster cluster) throws Exception {
        pki = new TestPki(dir, "radsec");
        for (String server : List.of("server-a", "server-b")) {
            radsecPorts.put(server, Ports.freePort());
            cluster.serverConfig(
                    server, """
                    radsec.enabled=true
                    radsec.port=%d
                    radsec.certificate=%s
                    radsec.key=%s
                    radsec.ca=%s
                    """.formatted(radsecPorts.get(server), pki.serverPem, pki.serverKey, pki.caPem));
        }
        cluster.nasConfig("nas.local.radsec=true\n"); // the loopback entry, over RadSec too
    }

    @Test
    void killingARadiusServerUnderRadsecLoadLosesNothingAcknowledged() throws Exception {
        Path acks = dir.resolve("acks.csv");
        LoadGenerator load = new LoadGenerator(
                LoadGenerator.Settings.builder(
                                List.of(
                                        new InetSocketAddress("127.0.0.1", radsecPorts.get("server-a")),
                                        new InetSocketAddress("127.0.0.1", radsecPorts.get("server-b"))),
                                RadiusClient.RADSEC_SECRET.getBytes(StandardCharsets.US_ASCII))
                        .transport(new Transport(
                                Transport.Kind.RADSEC,
                                2,
                                TestPki.clientContext(pki.client("nas-1"), pki.ca, "TLSv1.3")))
                        .nas(10)
                        .sessions(500)
                        .rate(500)
                        .duration(Duration.ofSeconds(25))
                        .interim(Duration.ofSeconds(5))
                        .timeout(Duration.ofSeconds(3))
                        .retries(4)
                        .retryOtherServer(true)
                        .stopAtEnd(true)
                        .ackLog(acks)
                        .build(),
                new PrintStream(System.out));
        LoadGenerator.Result[] result = new LoadGenerator.Result[1];
        Thread runner = new Thread(() -> {
            try {
                result[0] = load.run();
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
        runner.start();
        // 500 Starts, then about 100 a second (sessions / interim): some 6 s in
        Await.until(Duration.ofSeconds(30), "the load under way", () -> load.acknowledgedSoFar() >= 1_000);
        assertThat(runner.isAlive())
                .as("the fault comes under load, not after it")
                .isTrue();
        cluster.kill("server-a");
        runner.join();

        assertThat(result[0].failed())
                .as("every event acknowledged, through server-b after server-a died")
                .isZero();
        cluster.awaitConverged();

        // the last acknowledged event of every session must be what the cluster holds
        List<String> lines = Files.readAllLines(acks);
        Map<String, long[]> last = new HashMap<>();
        for (String line : lines.subList(1, lines.size())) {
            String[] f = line.split(",");
            if (f[3].equals("1")) {
                long time = Long.parseLong(f[2]);
                long[] previous = last.get(f[0]);
                if (previous == null || time >= previous[1]) {
                    last.put(f[0], new long[] {Long.parseLong(f[1]), time});
                }
            }
        }
        try (AdminClient admin = cluster.admin()) {
            AdminClient.State state = admin.state();
            assertThat(state.stopped()).isEqualTo(last.size());
            assertThat(state.active()).isZero();
            for (Map.Entry<String, long[]> e : last.entrySet()) {
                long[] key = Nas.sessionKey(e.getKey());
                AdminClient.Session s = admin.session(key[0], key[1]);
                assertThat(s.status()).as(e.getKey()).isEqualTo(SessionStatus.STOPPED);
                assertThat(s.sessionTime()).as(e.getKey()).isEqualTo(e.getValue()[1]);
            }
        }
    }
}

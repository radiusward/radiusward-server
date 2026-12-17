/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.client.TacacsClient;
import io.radiusward.testing.Await;
import io.radiusward.testing.Ports;
import io.radiusward.tools.admin.AdminClient;
import io.radiusward.tools.radclient.TacacsLoad;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/**
 * TACACS+ accounting (RFC 8907 §7, ADR 0070) when the leader is killed with -9: devices send accounting records to both
 * RADIUS servers over plain TACACS+. A record is answered SUCCESS only after its commit; one answered ERROR or not at
 * all during the election is sent again, unchanged, as a device does. Every record is acknowledged in the end and
 * committed exactly once: the cluster applies as many records as were sent, and the whole run sent again is all
 * duplicates. The process-level twin of the nightly Linux {@code TacacsFailoverIT}, on every pull request.
 */
@Epic("TACACS+")
@Feature("Accounting under fault")
@Link(name = "ADR 0070", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0070-tacacs-plus.md")
class TacacsFailoverIT extends E2eTestBase {

    private static final String KEY = "e2e-tacacs-key";
    private static final int TASKS = 1000; // START, two WATCHDOGs and STOP each: 4,000 records, 10 s at 400/s
    private static final int RECORDS = TASKS * 4;
    /** TACACS+ accounting records are kept from state version 10 on (ADR 0070). */
    private static final int TACACS_STATE_VERSION = 10;

    private final int[] ports = new int[2];

    @Override
    void configure(ProcessCluster cluster) throws Exception {
        List<String> servers = List.of("server-a", "server-b");
        for (int i = 0; i < 2; i++) {
            ports[i] = Ports.freePort();
            cluster.serverConfig(servers.get(i), """
                    tacacs.enabled=true
                    tacacs.plain.port=%d
                    """.formatted(ports[i]));
        }
        cluster.nasConfig("nas.local.tacacs.key=" + KEY + "\n"); // the loopback entry, a plain TACACS+ device too
    }

    @Test
    void killingTheLeaderLosesNoAcknowledgedTacacsRecordAndCommitsNoneTwice() throws Exception {
        cluster.awaitActiveVersion(TACACS_STATE_VERSION);
        long startTime = System.currentTimeMillis() / 1000;
        long appliedBefore = applied();

        TacacsLoad.Result[] result = new TacacsLoad.Result[1];
        TacacsLoad first = load(startTime, 400);
        Thread runner = new Thread(() -> {
            try {
                result[0] = first.run();
            } catch (Exception e) {
                throw new RuntimeException(e);
            }
        });
        runner.start();
        Await.until(Duration.ofSeconds(30), "the load under way", () -> first.acknowledgedSoFar() >= 1200);
        assertThat(runner.isAlive())
                .as("the fault comes under load, not after it")
                .isTrue();
        String leader = cluster.awaitLeader();
        cluster.kill(leader);
        runner.join();

        assertThat(result[0].failed())
                .as("every record acknowledged in the end")
                .isZero();
        assertThat(result[0].acknowledged()).isEqualTo(RECORDS);
        cluster.awaitConverged();
        long appliedAfterRun = applied();
        assertThat(appliedAfterRun - appliedBefore)
                .as("each record committed once, however often it was sent")
                .isEqualTo(RECORDS);

        TacacsLoad.Result again = load(startTime, 2000).run(); // the same records: same tasks, same start time
        assertThat(again.failed()).isZero();
        cluster.awaitConverged();
        assertThat(applied() - appliedAfterRun)
                .as("sent again: nothing committed anew")
                .isZero();

        cluster.start(leader);
        cluster.awaitReady(leader);
        cluster.awaitConverged();
    }

    /** A run of the same records each time: its connections alternate between the two RADIUS servers. */
    private TacacsLoad load(long startTime, int rate) {
        AtomicInteger next = new AtomicInteger();
        return new TacacsLoad(new TacacsLoad.Settings(
                () -> TacacsClient.plain("127.0.0.1", ports[next.getAndIncrement() % 2], KEY),
                "load",
                "e2e",
                TASKS,
                2,
                4,
                rate,
                5,
                null,
                startTime));
    }

    private long applied() {
        try (AdminClient admin = cluster.admin()) {
            return admin.state().applied();
        }
    }
}

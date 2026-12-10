/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.client.TacacsClient;
import io.radiusward.cluster.node.ClusterNode;
import io.radiusward.cluster.service.AccountingStateMachine;
import io.radiusward.common.config.Config;
import io.radiusward.server.RadiusServer;
import io.radiusward.server.TacacsConfig;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tools.admin.AdminClient;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * TACACS+ accounting through a three-member cluster (ADR 0070, T6): a record is answered only after its commit; one
 * sent again, in a new session or to another RADIUS server, is a duplicate the cluster recognises; a later WATCHDOG of
 * the same task is a record of its own; records go on across a leader failover; before state version 10 is active
 * they are answered with ERROR and not recorded.
 */
@Epic("Accounting")
@Feature("TACACS+")
@Link(name = "ADR 0070", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0070-tacacs-plus.md")
class TacacsAccountingIT {

    private static final String KEY = "tac_plus_key";

    @TempDir
    Path dir;

    private LocalCluster cluster;

    @AfterEach
    void stop() {
        if (cluster != null) {
            cluster.close();
        }
    }

    private RadiusServer server(int id) {
        Config config = Config.of(Map.of(
                "tacacs.enabled",
                "true",
                "tacacs.plain.port",
                "0",
                "tacacs.auth.timeout",
                "30s",
                "nas." + LocalCluster.NAS_NAME + ".tacacs.key",
                KEY));
        return cluster.startServer(
                id, 0, LocalCluster.registry(), b -> b.tacacs(TacacsConfig.from(config, "127.0.0.1")));
    }

    private static TacacsClient client(RadiusServer server) {
        return TacacsClient.plain("127.0.0.1", server.tacacsPort(false), KEY).timeout(Duration.ofSeconds(30));
    }

    @Test
    void recordsAreCommittedOnceAndGoOnAcrossALeaderFailover() throws Exception {
        cluster = LocalCluster.builder(dir.resolve("cluster").toFile())
                .members(3)
                .radiusServers(1) // its accounting starts the log the members report their versions on
                // members report their supported version with their log positions, for the purge
                .purge(new io.radiusward.cluster.node.LogPurgeConfig(true, false, 128 << 20, Duration.ofSeconds(1)))
                .start();
        RadiusServer a = server(2);
        RadiusServer b = server(3);
        cluster.awaitLeader();
        cluster.awaitServersConnected();
        try (FakeNas nas = new FakeNas()) {
            nas.ack(cluster.radiusServer(0).radiusPort(), AccountingRequest.request(1, 1, "warm-up", 0));
        }
        try (AdminClient admin = cluster.admin()) {
            Await.until(
                    Duration.ofSeconds(30),
                    "state version 10 activated",
                    () -> admin.state().activeVersion() >= AccountingStateMachine.STATE_VERSION);
        }
        try (TacacsClient first = client(a);
                TacacsClient second = client(b)) {
            String[] start = {"task_id=7", "start_time=1765400000", "service=shell"};
            TacacsClient.Reply recorded = first.account(Tacacs.ACCT_FLAG_START, "alice", start);
            assertThat(recorded.status()).isEqualTo(Tacacs.ACCT_STATUS_SUCCESS);
            assertThat(first.account(Tacacs.ACCT_FLAG_START, "alice", start).passed())
                    .as("sent again in a new session: a duplicate, acknowledged")
                    .isTrue();
            assertThat(second.account(Tacacs.ACCT_FLAG_START, "alice", start).passed())
                    .as("and to another RADIUS server")
                    .isTrue();
            assertThat(first.account(
                                    Tacacs.ACCT_FLAG_WATCHDOG, "alice", "task_id=7", "elapsed_time=60", "service=shell")
                            .passed())
                    .isTrue();

            ClusterNode leader = cluster.awaitLeader();
            cluster.stopNode(leader.config().nodeId());
            assertThat(first.account(
                                    Tacacs.ACCT_FLAG_STOP,
                                    "alice",
                                    "task_id=7",
                                    "stop_time=1765400300",
                                    "elapsed_time=300",
                                    "service=shell")
                            .passed())
                    .as("committed by the new leader")
                    .isTrue();
        }
        String metrics = a.metrics() + b.metrics();
        assertThat(metrics)
                .contains("radiusward_server_tacacs_total{server=\"2\",transport=\"plain\",result=\"accounted\"} 3")
                .contains(
                        "radiusward_server_tacacs_total{server=\"2\",transport=\"plain\",result=\"accounting_duplicates\"} 1")
                .contains(
                        "radiusward_server_tacacs_total{server=\"3\",transport=\"plain\",result=\"accounting_duplicates\"} 1");
    }

    @Test
    void beforeVersion10IsActiveRecordsAreNotKept() throws Exception {
        cluster = LocalCluster.builder(dir.resolve("cluster").toFile())
                .members(3)
                .radiusServers(0)
                .settings(AccountingStateMachine.Settings.defaults(1_000).withSupportedVersion(9))
                .start();
        RadiusServer server = server(1);
        cluster.awaitLeader();
        cluster.awaitServersConnected();
        try (TacacsClient client = client(server)) {
            TacacsClient.Reply r = client.account(Tacacs.ACCT_FLAG_START, "alice", "task_id=8");
            assertThat(r.status()).isEqualTo(Tacacs.ACCT_STATUS_ERROR);
            assertThat(r.serverMessage()).isEqualTo("TACACS+ accounting is not active in the cluster yet");
        }
    }
}

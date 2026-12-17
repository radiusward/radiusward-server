/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import java.time.Duration;
import org.junit.jupiter.api.Test;

/**
 * The leader restarts and is elected again before the other members notice it was gone (here a 10 s heartbeat
 * timeout). Its new term closes the RADIUS servers' sessions as timed out, and their connection to the same member's
 * ingress simply comes back, so nothing tells them at once: Aeron's client gave up on the closed session only after
 * about 30 s, without an answer all along. They notice that the cluster stopped answering and connect again.
 */
@Epic("Cluster")
@Feature("Failover")
class LeaderRestartIT extends E2eTestBase {

    @Override
    void configure(ProcessCluster cluster) throws Exception {
        cluster.clusterConfig("cluster.leader.heartbeat.timeout=10s");
    }

    @Test
    void aLeaderBackBeforeTheOthersNoticedLeavesNoRadiusServerBehind() throws Exception {
        int port = cluster.radiusPort("server-a");
        nas.ack(port, Nas.request(1, 1, "restart-1", 0));
        String leader = cluster.awaitLeader();
        cluster.stop(leader);
        cluster.start(leader); // back before the others give up on it
        cluster.awaitLeader();
        // within 15 s: the cluster client notices its unanswered commands (5 s) and connects again; Aeron's own
        // client gave up on the closed session only after about 30 s
        byte[] answer = nas.exchange(port, Nas.request(2, 3, "restart-1", 60), 5, Duration.ofSeconds(3));
        assertThat(answer)
                .as("server-a answered again after the leader's restart")
                .isNotNull();
    }
}

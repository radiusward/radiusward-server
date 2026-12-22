/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** {@code GET /sinks}: the sinks as the cluster keeps them, how far behind each is, for config.api.token only. */
class SinksApiTest {

    private final StoreSweepTest.Cluster cluster = new StoreSweepTest.Cluster();

    @AfterEach
    void close() throws Exception {
        cluster.close();
    }

    private static CoaApiTest.Answer call(SinksApi api, String method, String token) throws Exception {
        CoaApiTest.Exchange e = new CoaApiTest.Exchange(method, "/sinks", token, "");
        api.handle(e);
        return e.answer.get(10, TimeUnit.SECONDS);
    }

    @Test
    void eachSinkSaysHowFarBehindItIsAndWhetherItsLeaseIsHeld() {
        Instant now = Instant.parse("2026-12-22T10:00:00Z");
        String json = SinksApi.json(
                new ClusterQueries.Sinks(
                        5_000,
                        List.of(
                                new ClusterQueries.Sink(
                                        "pg", 5_000, 2, 7, now.toEpochMilli() + 30_000, true, false, false),
                                new ClusterQueries.Sink("kafka", 1_000, -1, 3, 0, false, true, false),
                                new ClusterQueries.Sink(
                                        "old", 6_000, 1, 1, now.toEpochMilli() - 1, false, false, true))),
                now);
        assertThat(json)
                .isEqualTo("{\"logPosition\":5000,\"sinks\":["
                        + "{\"name\":\"pg\",\"required\":true,\"detached\":false,\"resync\":false,\"behindBytes\":0,"
                        + "\"caughtUp\":true,\"leaseHeld\":true,\"owner\":2,\"leaseUntil\":\"2026-12-22T10:00:30Z\"},"
                        + "{\"name\":\"kafka\",\"required\":false,\"detached\":true,\"resync\":false,"
                        + "\"behindBytes\":4000,\"caughtUp\":false,\"leaseHeld\":false},"
                        + "{\"name\":\"old\",\"required\":false,\"detached\":false,\"resync\":true,\"behindBytes\":0,"
                        + "\"caughtUp\":true,\"leaseHeld\":false}]}");
    }

    @Test
    void theClustersAnswerForConfigApiTokenOnly() throws Exception {
        Config config = Config.of(Map.of(
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.api.token", "a-harbour-token-of-16",
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", "s"));
        VirtualServers servers = VirtualServers.from(config, "127.0.0.1", 0, -1);
        ApiTokens tokens = ApiTokens.of("config.api.token", "the-config-token-16", servers);
        cluster.sinks = new ClusterQueries.Sinks(
                900, List.of(new ClusterQueries.Sink("pg", 100, -1, 0, 0, true, false, false)));
        SinksApi api = new SinksApi(tokens, () -> cluster.queries);
        CoaApiTest.Answer ok = call(api, "GET", "the-config-token-16");
        assertThat(ok.status()).isEqualTo(200);
        assertThat(ok.body()).contains("\"name\":\"pg\",\"required\":true").contains("\"behindBytes\":800");
        assertThat(call(api, "GET", "a-harbour-token-of-16").status())
                .as("a virtual server's")
                .isEqualTo(403);
        assertThat(call(api, "GET", "wrong-token-of-16-x").status()).isEqualTo(401);
        assertThat(call(api, "POST", "the-config-token-16").status())
                .as("read-only")
                .isEqualTo(405);
        cluster.fillRing();
        assertThat(call(api, "GET", "the-config-token-16").status())
                .as("the cluster does not answer")
                .isEqualTo(503);
        cluster.resume();
        assertThat(call(new SinksApi(tokens, () -> null), "GET", "the-config-token-16")
                        .status())
                .isEqualTo(503);
    }
}

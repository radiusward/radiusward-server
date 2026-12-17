/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.client.CoaListener;
import io.radiusward.testing.AccountingRequest;
import io.radiusward.testing.Ports;
import io.radiusward.testing.Reports;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * CoA and Disconnect (RFC 5176, ADR 0036) across RADIUS servers: a session accounted through server-a is disconnected
 * through server-b's API. Server-b knows nothing of it but what the cluster replicated: it finds the user's session
 * there, with the attributes that name it to its NAS, and sends the Disconnect-Request to the NAS entry's CoA port.
 * After the NAS's Disconnect-ACK the Stop it sends ends the session in the cluster.
 */
@Epic("Authentication")
@Feature("CoA and Disconnect")
@Link(
        name = "ADR 0036",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0036-coa-and-session-identity.md")
class CoaAcrossServersIT extends E2eTestBase {

    private static final String TOKEN = "an-e2e-coa-api-token";
    /** The state version from which a session keeps the attributes that name it to its NAS (ADR 0036). */
    private static final int SESSION_IDENTITY_VERSION = 7;

    private final HttpClient http = HttpClient.newHttpClient();
    private CoaListener coaNas; // the NAS entry's CoA port: acknowledges every request

    @Override
    void configure(ProcessCluster cluster) throws Exception {
        coaNas = CoaListener.bind(Ports.freePort(), ProcessCluster.SECRET);
        for (String server : new String[] {"server-a", "server-b"}) {
            cluster.serverConfig(server, "coa.enabled=true\ncoa.api.token=" + TOKEN + "\n");
        }
        cluster.nasConfig("nas.local.coa.port=" + coaNas.port() + "\n");
    }

    @AfterEach
    void closeNas() {
        if (coaNas != null) {
            coaNas.close();
        }
    }

    @Test
    void aSessionAccountedThroughOneServerIsDisconnectedThroughTheOther() throws Exception {
        cluster.awaitActiveVersion(SESSION_IDENTITY_VERSION); // identities are kept from then on
        Reports.step("dave's session starts through server-a", () -> {
            nas.ack(
                    cluster.radiusPort("server-a"),
                    AccountingRequest.of(1, AccountingRequest.START)
                            .session("coa-dave-1")
                            .attribute(1, "dave")
                            .build());
            nas.ack(
                    cluster.radiusPort("server-a"),
                    AccountingRequest.of(2, AccountingRequest.START)
                            .session("coa-erin-1")
                            .attribute(1, "erin")
                            .build());
            cluster.awaitConverged();
        });

        HttpResponse<String> disconnect = post("server-b", "/coa/disconnect?user=dave");
        assertThat(disconnect.statusCode()).as(disconnect.body()).isEqualTo(200);
        assertThat(disconnect.body())
                .as("found in the replicated state, acknowledged by the NAS")
                .contains("\"session\":\"coa-dave-1\"")
                .contains("\"user\":\"dave\"")
                .contains("\"result\":\"ack\"")
                .doesNotContain("coa-erin-1");
        assertThat(coaNas.received())
                .as("one Disconnect-Request, to the NAS entry's CoA port")
                .hasSize(1);

        assertThat(post("server-a", "/coa/disconnect?user=nobody").body())
                .as("a user without sessions")
                .isEqualTo("{\"sessions\":[]}");
        Reports.step("the NAS's Stop, through server-b, ends the session in the cluster", () -> {
            nas.ack(
                    cluster.radiusPort("server-b"),
                    AccountingRequest.of(3, AccountingRequest.STOP)
                            .session("coa-dave-1")
                            .sessionTime(30)
                            .attribute(1, "dave")
                            .build());
            cluster.awaitConverged();
        });
        assertThat(post("server-a", "/coa/disconnect?user=dave").body())
                .as("no open session of dave left, on either server")
                .isEqualTo("{\"sessions\":[]}");
    }

    private HttpResponse<String> post(String server, String path) throws Exception {
        return http.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + cluster.managementPort(server) + path))
                        .header("Authorization", "Bearer " + TOKEN)
                        .timeout(Duration.ofSeconds(15))
                        .POST(HttpRequest.BodyPublishers.noBody())
                        .build(),
                HttpResponse.BodyHandlers.ofString());
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.linux;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.testing.Await;
import io.radiusward.testing.Reports;
import java.time.Duration;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * The configuration database down (ADR 0074, V6a): a virtual server written through the API, a catch-all on ports 1814
 * (accounting) and 1815 (authentication, on in the shipped configuration) of both RADIUS servers, keeps answering its NAS while PostgreSQL is stopped; {@code /state} says the database cannot
 * be read and the API refuses writes with 503, never a half-applied change. Once PostgreSQL is back, the servers read it
 * again and a deletion through the API reaches both.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
@Link(
        name = "ADR 0074",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0074-virtual-servers.md")
class ConfigDatabaseOutageIT {

    private static final String TOKEN = "linux-tests-config-api-token";
    private static final List<String> AUTH = List.of("Authorization: Bearer " + TOKEN);
    private static final Pattern SECRET = Pattern.compile("\"secret\":\"([^\"]+)\"");
    private static final Pattern VERSION = Pattern.compile("\"version\":(\\d+)");

    @Test
    void virtualServersStayAsTheyAreWhileTheDatabaseIsDownAndWritesResumeAfter() {
        ContainerCluster.Options options = ContainerCluster.Options.defaults()
                .postgres(true)
                .serverEnv("RADIUSWARD_CONFIG_SQL_URL", ContainerCluster.JDBC_URL)
                .serverEnv("RADIUSWARD_CONFIG_SQL_USER", "radiusward")
                .serverEnv("RADIUSWARD_CONFIG_SQL_PASSWORD", "radiusward")
                .serverEnv("RADIUSWARD_CONFIG_SQL_POLL", "1s")
                .serverEnv("RADIUSWARD_CONFIG_API_TOKEN", TOKEN)
                .serverEnv("RADIUSWARD_CONFIG_SECRETS_KEY_FILE", "/tmp/config-secrets.key");
        try (ContainerCluster cluster = new ContainerCluster("config-database-outage", options)) {
            cluster.start();
            ContainerCluster.Member a = cluster.radiusServers().get(0);
            ContainerCluster.Member b = cluster.radiusServers().get(1);

            String created = cluster.http(
                    a,
                    "POST",
                    "/virtual-servers",
                    AUTH,
                    "{\"name\":\"harbour\",\"settings\":{\"accounting.port\":\"1814\",\"auth.port\":\"1815\","
                            + "\"catch-all.address\":\""
                            + ContainerCluster.TOOLS_IP + "/32\"}}");
            assertThat(created).as("created through server-a's API").startsWith("HTTP/1.1 201");
            Matcher secret = SECRET.matcher(created);
            assertThat(secret.find()).as("the catch-all's secret, shown once").isTrue();
            String harbourSecret = secret.group(1);

            Reports.step("both servers answer harbour's NAS on port 1814", () -> {
                for (ContainerCluster.Member m : List.of(a, b)) {
                    Await.until(
                            Duration.ofSeconds(30),
                            "harbour on " + m.name(),
                            () -> account(cluster, m, harbourSecret, "up-" + m.name()));
                }
            });

            cluster.stopPostgres();
            Reports.step("the database down: harbour stays, the API refuses writes", () -> {
                for (ContainerCluster.Member m : List.of(a, b)) {
                    Await.until(
                            Duration.ofSeconds(30),
                            m.name() + " reports the database unreadable",
                            () -> state(cluster, m).contains("the configuration database cannot be read"));
                }
                ContainerCluster.sleep(5_000); // several polls while it is down
                for (ContainerCluster.Member m : List.of(a, b)) {
                    assertThat(account(cluster, m, harbourSecret, "down-" + m.name()))
                            .as(m.name() + " still answers harbour's NAS")
                            .isTrue();
                    assertThat(state(cluster, m)).contains("\"harbour\":{\"source\":\"database\"");
                }
                assertThat(
                                cluster.http(
                                        a,
                                        "POST",
                                        "/virtual-servers",
                                        AUTH,
                                        "{\"name\":\"marina\",\"settings\":{\"accounting.port\":\"1816\",\"auth.port\":\"1817\"}}"))
                        .as("a write cannot be stored")
                        .startsWith("HTTP/1.1 503");
            });

            cluster.startPostgres();
            Reports.step("the database back: read again, a deletion reaches both", () -> {
                for (ContainerCluster.Member m : List.of(a, b)) {
                    Await.until(
                            Duration.ofSeconds(30),
                            m.name() + " reads the database again",
                            () -> !state(cluster, m).contains("the configuration database cannot be read"));
                }
                Matcher version = VERSION.matcher(cluster.http(b, "GET", "/virtual-servers/harbour", AUTH, null));
                assertThat(version.find()).isTrue();
                List<String> ifMatch = List.of(AUTH.getFirst(), "If-Match: \"" + version.group(1) + "\"");
                assertThat(cluster.http(b, "DELETE", "/virtual-servers/harbour", ifMatch, null))
                        .as("deleted through server-b's API")
                        .startsWith("HTTP/1.1 204");
                for (ContainerCluster.Member m : List.of(a, b)) {
                    Await.until(
                            Duration.ofSeconds(30),
                            "harbour gone from " + m.name(),
                            () -> !state(cluster, m).contains("\"harbour\":"));
                }
            });
        }
    }

    /** Whether {@code m} answers an Accounting-Request Start from the tools container on harbour's port 1814. */
    private static boolean account(ContainerCluster cluster, ContainerCluster.Member m, String secret, String session) {
        return cluster.radiusward(
                                "radclient",
                                "acct",
                                "--server",
                                m.ip() + ":1814",
                                "--secret",
                                secret,
                                "--status",
                                "start",
                                "--session-id",
                                session,
                                "--message-authenticator",
                                "--retries",
                                "2",
                                "--timeout",
                                "2s")
                        .getExitCode()
                == 0;
    }

    private static String state(ContainerCluster cluster, ContainerCluster.Member m) {
        return cluster.radiusward("probe", "http://" + m.ip() + ":9090/state").getStdout();
    }
}

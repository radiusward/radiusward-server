/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.testing.Await;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AuthLogTest {

    @TempDir
    Path dir;

    @Test
    void dailyJsonLinesFiles() throws Exception {
        try (AuthLog log = AuthLog.from(
                Config.of(Map.of("auth.log.dir", dir.resolve("auth").toString())))) {
            assertThat(log.record(new AuthLog.Entry(
                            Instant.parse("2027-01-14T23:59:59Z"), "edge-1", "alice", "aa-bb", true, null)))
                    .isTrue();
            log.record(new AuthLog.Entry(
                    Instant.parse("2027-01-15T00:00:01Z"), "edge-1", "bo\"b", null, false, "user not in any store"));
            Await.until(Duration.ofSeconds(5), "log.written() == 2", () -> log.written() == 2);
            assertThat(Files.readAllLines(dir.resolve("auth/auth-2027-01-14.jsonl")))
                    .containsExactly("{\"time\":\"2027-01-14T23:59:59Z\",\"nas\":\"edge-1\",\"user\":\"alice\","
                            + "\"station\":\"aa-bb\",\"result\":\"accept\"}");
            assertThat(Files.readAllLines(dir.resolve("auth/auth-2027-01-15.jsonl")))
                    .containsExactly("{\"time\":\"2027-01-15T00:00:01Z\",\"nas\":\"edge-1\",\"user\":\"bo\\\"b\","
                            + "\"station\":null,\"result\":\"reject\",\"reason\":\"user not in any store\"}");
        }
    }

    @Test
    void aFullQueueOrAFailingTargetLosesEntriesWithoutWaiting() throws Exception {
        Path file = Files.writeString(dir.resolve("not-a-directory"), "");
        try (AuthLog log = new AuthLog(1, file, null, new Properties(), "auth_log")) {
            int offered = 0;
            for (int i = 0; i < 1000; i++) {
                if (log.record(new AuthLog.Entry(Instant.now(), "n", "u", null, true, null))) {
                    offered++;
                }
            }
            int accepted = offered;
            Await.until(Duration.ofSeconds(5), "log.failed() == accepted", () -> log.failed() == accepted);
            assertThat(log.dropped()).isEqualTo(1000 - offered).isPositive();
            assertThat(log.written()).isZero();
            io.radiusward.common.management.PrometheusWriter w = new io.radiusward.common.management.PrometheusWriter();
            log.writeMetrics(w, "1");
            assertThat(w.finish())
                    .contains("radiusward_server_auth_log_entries_total{server=\"1\",result=\"dropped\"}");
        }
    }

    @Test
    void configuration() {
        assertThat(AuthLog.from(Config.of(Map.of()))).isNull();
        assertThatThrownBy(() -> AuthLog.from(Config.of(Map.of("auth.log.dir", "x", "auth.log.queue", "0"))))
                .isInstanceOf(ConfigException.class);
        assertThatThrownBy(() -> AuthLog.from(
                        Config.of(Map.of("auth.log.sql.url", "jdbc:x", "auth.log.sql.table", "x; DROP TABLE y"))))
                .isInstanceOf(ConfigException.class);
        assertThat(List.of(AuthLog.json(new AuthLog.Entry(Instant.EPOCH, "n", null, null, false, null))))
                .containsExactly("{\"time\":\"1970-01-01T00:00:00Z\",\"nas\":\"n\",\"user\":null,\"station\":null,"
                        + "\"result\":\"reject\"}");
        assertThat(AuthLog.json(new AuthLog.Entry(Instant.EPOCH, "harbour", "aps", "anna", null, true, null)))
                .as("another virtual server's lines name it (ADR 0074, V4)")
                .isEqualTo("{\"time\":\"1970-01-01T00:00:00Z\",\"virtualServer\":\"harbour\",\"nas\":\"aps\","
                        + "\"user\":\"anna\",\"station\":null,\"result\":\"accept\"}");
    }

    @Test
    void causesLoseTheirTrailingColon() {
        assertThat(AccessWorker.withoutTrailingColon("user not in any store: ")).isEqualTo("user not in any store");
        assertThat(AccessWorker.withoutTrailingColon("outside Login-Time ")).isEqualTo("outside Login-Time");
        assertThat(AccessWorker.withoutTrailingColon(": ")).isEmpty();
    }

    @Test
    void aTacacsLineSaysSoAndNamesItsCommandWhileRadiusLinesStayAsBefore() {
        java.time.Instant t = java.time.Instant.parse("2026-12-21T10:00:00Z");
        assertThat(AuthLog.json(new AuthLog.Entry(
                        t,
                        "default",
                        "core",
                        "alice",
                        "10.8.0.14",
                        false,
                        "TACACS+ authorization of reload: denied by line 9",
                        AuthLog.TACACS,
                        "reload")))
                .isEqualTo("{\"time\":\"2026-12-21T10:00:00Z\",\"nas\":\"core\",\"user\":\"alice\",\"station\":"
                        + "\"10.8.0.14\",\"result\":\"reject\",\"reason\":\"TACACS+ authorization of reload: denied by"
                        + " line 9\",\"protocol\":\"tacacs\",\"command\":\"reload\"}");
        assertThat(AuthLog.json(new AuthLog.Entry(t, "core", "bob", null, true, null)))
                .as("a RADIUS line as before: no protocol")
                .isEqualTo(
                        "{\"time\":\"2026-12-21T10:00:00Z\",\"nas\":\"core\",\"user\":\"bob\",\"station\":null,\"result\":"
                                + "\"accept\"}");
        assertThat(AuthLog.json(
                        new AuthLog.Entry(t, "default", "core", "carol", null, true, null, AuthLog.TACACS, null)))
                .as("a TACACS+ login: no command")
                .endsWith("\"result\":\"accept\",\"protocol\":\"tacacs\"}");
    }

    @Test
    void whatDecidedIsWrittenWhenKnown() {
        assertThat(AuthLog.json(new AuthLog.Entry(
                        java.time.Instant.parse("2026-12-21T10:00:00Z"),
                        "default",
                        "ap-1",
                        "j.meyer",
                        null,
                        true,
                        null,
                        AuthLog.RADIUS,
                        null,
                        "PEAP",
                        null,
                        "sql",
                        "staff,vpn",
                        "VLAN 120 · Session-Timeout 28800 s",
                        false)))
                .endsWith("\"method\":\"PEAP\",\"store\":\"sql\",\"groups\":\"staff,vpn\","
                        + "\"replySummary\":\"VLAN 120 · Session-Timeout 28800 s\",\"oneTimeCode\":false}");
        assertThat(AccessWorker.store(null)).isNull();
        assertThat(AccessWorker.groups(null)).isNull();
        UserDirectory.Found alone = new UserDirectory.Found(
                "file", new io.radiusward.auth.UserRecord("j.meyer", List.of(), List.of(), List.of()));
        assertThat(AccessWorker.store(alone)).isEqualTo("file");
        assertThat(AccessWorker.groups(alone)).as("in no group").isNull();
        UserDirectory.Found grouped = new UserDirectory.Found(
                "sql",
                new io.radiusward.auth.UserRecord(
                        "j.meyer",
                        List.of(),
                        List.of(),
                        List.of(
                                new io.radiusward.auth.UserRecord.Group("staff", List.of(), List.of()),
                                new io.radiusward.auth.UserRecord.Group("vpn", List.of(), List.of()))));
        assertThat(AccessWorker.groups(grouped)).isEqualTo("staff,vpn");
    }

    @Test
    void whereTheDeviceConnectedIsWrittenWhenTheRequestNamedIt() {
        java.time.Instant t = java.time.Instant.parse("2026-12-22T10:00:00Z");
        assertThat(AuthLog.json(new AuthLog.Entry(
                        t,
                        "default",
                        "sw-3",
                        "erin",
                        "84-63-B0-E4-B2-BA",
                        false,
                        "wrong password",
                        AuthLog.RADIUS,
                        null,
                        "PEAP",
                        "Wireless-802.11",
                        "sql",
                        null,
                        null,
                        null,
                        "Gi1/0/12",
                        "A4-83-E7-00-11-22:staff")))
                .endsWith("\"nasPortId\":\"Gi1/0/12\",\"calledStation\":\"A4-83-E7-00-11-22:staff\"}");
        assertThat(AuthLog.json(new AuthLog.Entry(
                        t,
                        "default",
                        "sw-3",
                        "erin",
                        null,
                        true,
                        null,
                        AuthLog.RADIUS,
                        null,
                        "PAP",
                        null,
                        "sql",
                        null,
                        null,
                        true)))
                .as("not named: not written")
                .doesNotContain("nasPortId")
                .doesNotContain("calledStation");
    }

    @Test
    void theMethodAndPortTypeAreWrittenWhenKnown() {
        java.time.Instant t = java.time.Instant.parse("2026-12-21T10:00:00Z");
        assertThat(AuthLog.json(new AuthLog.Entry(
                        t,
                        "default",
                        "ap-1",
                        "j.meyer",
                        "3C-22",
                        false,
                        "wrong password",
                        AuthLog.RADIUS,
                        null,
                        "PEAP",
                        "Wireless-802.11")))
                .endsWith("\"reason\":\"wrong password\",\"method\":\"PEAP\",\"nasPortType\":\"Wireless-802.11\"}");
    }

    @Test
    void aRequestsNasPortTypeIsNamed() {
        assertThat(AccessWorker.nasPortType(TracerTest.packet(HandlerFixture.AccessRequestBuilder.pap(
                        "u", "p", HandlerFixture.AccessRequestBuilder.attribute(61, new byte[] {0, 0, 0, 19})))))
                .isEqualTo("Wireless-802.11");
        assertThat(AccessWorker.nasPortType(TracerTest.packet(HandlerFixture.AccessRequestBuilder.pap(
                        "u", "p", HandlerFixture.AccessRequestBuilder.attribute(61, new byte[] {0, 0, 0, 15})))))
                .isEqualTo("Ethernet");
        assertThat(AccessWorker.nasPortType(TracerTest.packet(HandlerFixture.AccessRequestBuilder.pap(
                        "u", "p", HandlerFixture.AccessRequestBuilder.attribute(61, new byte[] {0, 0, 0, 99})))))
                .isEqualTo("other");
        assertThat(AccessWorker.nasPortType(TracerTest.packet(HandlerFixture.AccessRequestBuilder.pap("u", "p"))))
                .as("none sent")
                .isNull();
        assertThat(AccessWorker.nasPortType(TracerTest.packet(HandlerFixture.AccessRequestBuilder.pap(
                        "u", "p", HandlerFixture.AccessRequestBuilder.attribute(61, new byte[] {0, 19})))))
                .as("not four bytes: not a NAS-Port-Type")
                .isNull();
        assertThat(AccessWorker.nasPortType(TracerTest.packet(HandlerFixture.AccessRequestBuilder.pap(
                        "u", "p", HandlerFixture.AccessRequestBuilder.attribute(61, new byte[] {0, 0, 0, 32})))))
                .isEqualTo("PPPoEoE");
        assertThat(AccessWorker.nasPortType(TracerTest.packet(HandlerFixture.AccessRequestBuilder.pap(
                        "u", "p", HandlerFixture.AccessRequestBuilder.attribute(61, new byte[] {(byte) 0xFF, 0, 0, 1
                        })))))
                .as("a negative value")
                .isEqualTo("other");
        assertThat(StoreAccessHandler.eapName(13)).isEqualTo("EAP-TLS");
        assertThat(StoreAccessHandler.eapName(99)).as("a type it does not name").isEqualTo("EAP");
    }
}

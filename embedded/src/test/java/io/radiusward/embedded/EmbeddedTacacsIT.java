/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.embedded;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.client.TacacsClient;
import io.radiusward.export.TacacsRecord;
import io.radiusward.tacacs.codec.Tacacs;
import java.util.List;
import org.junit.jupiter.api.Test;

/** TACACS+ (ADR 0070) as a developer tests a device's administration: logins, command authorization, accounting. */
class EmbeddedTacacsIT {

    @Test
    void aDeviceLogsInIsAuthorizedByTheRulesAndAccountsThroughTheCluster() throws Exception {
        try (EmbeddedRadiusward radius = EmbeddedRadiusward.builder()
                        .user("alice", "arctangent")
                        .user("dave", "helpdesk")
                        .enablePassword(15, "topsecret")
                        .tacacsRules(
                                "commands show-only",
                                "    permit  show .*",
                                "    deny    .*",
                                "alice  priv-lvl=15  commands=all",
                                "dave   priv-lvl=1   commands=show-only")
                        .start();
                TacacsClient device = radius.tacacsClient();
                TacacsClient overTls = radius.tacacsTlsClient("core-sw-1")) {
            assertThat(device.pap("alice", "arctangent").passed()).isTrue();
            assertThat(device.pap("alice", "wrong").passed()).isFalse();
            assertThat(device.chap("dave", "helpdesk").passed()).isTrue();
            assertThat(device.enable("alice", 15, "topsecret").passed()).isTrue();
            assertThat(overTls.pap("alice", "arctangent").passed())
                    .as("over TLS with a certificate of the throwaway CA")
                    .isTrue();

            TacacsClient.Reply shell = device.authorize("alice", "service=shell", "cmd=");
            assertThat(shell.passed()).isTrue();
            assertThat(shell.arguments()).contains("priv-lvl=15");
            assertThat(device.authorize("dave", "service=shell", "cmd=show", "cmd-arg=version")
                            .passed())
                    .isTrue();
            assertThat(device.authorize("dave", "service=shell", "cmd=configure", "cmd-arg=terminal")
                            .passed())
                    .as("not in show-only")
                    .isFalse();

            String[] start = {"task_id=1", "service=shell", "start_time=1765400000"};
            assertThat(device.account(Tacacs.ACCT_FLAG_START, "alice", start).passed())
                    .isTrue();
            assertThat(device.account(Tacacs.ACCT_FLAG_START, "alice", start).passed())
                    .as("sent again: a duplicate, acknowledged and kept once")
                    .isTrue();
            assertThat(overTls.account(Tacacs.ACCT_FLAG_STOP, "alice", "task_id=1", "service=shell", "elapsed_time=60")
                            .passed())
                    .isTrue();
            List<TacacsRecord> records = radius.awaitTacacsAccounting(2);
            assertThat(records).extracting(TacacsRecord::type).containsExactly("start", "stop");
            assertThat(records.get(1).user()).isEqualTo("alice");
            assertThat(records.get(1).argument("elapsed_time")).isEqualTo("60");
            assertThat(radius.accounting()).as("no RADIUS accounting").isEmpty();
        }
    }

    @Test
    void theTacacsPortsStayAcrossARestartOfTheServer() throws Exception {
        try (EmbeddedRadiusward radius = EmbeddedRadiusward.builder()
                .user("alice", "arctangent")
                .tacacs()
                .start()) {
            int plain = radius.tacacsPort();
            int tls = radius.tacacsTlsPort();
            radius.stopServer(0);
            radius.startServer(0);
            assertThat(radius.tacacsPort()).isEqualTo(plain);
            assertThat(radius.tacacsTlsPort()).isEqualTo(tls);
            try (TacacsClient device = radius.tacacsClient()) {
                assertThat(device.pap("alice", "arctangent").passed()).isTrue();
                assertThat(device.authorize("alice", "service=shell", "cmd=").serverMessage())
                        .as("no rules: authorization is not available")
                        .isEqualTo("TACACS+ authorization is not available");
            }
        }
    }

    @Test
    void withoutTacacsItsPortsAreNotThere() {
        try (EmbeddedRadiusward radius = EmbeddedRadiusward.builder().start()) {
            assertThatThrownBy(radius::tacacsPort)
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageContaining("tacacs()");
            assertThat(radius.tacacsAccounting()).isEmpty();
        }
    }
}

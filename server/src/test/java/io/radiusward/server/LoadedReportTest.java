/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** What a server reports it has loaded (ADR 0080): NAS entries by a checksum without secrets, and its rules file. */
class LoadedReportTest {

    private static Config nas(Map<String, String> more) {
        Map<String, String> m = new HashMap<>(Map.of(
                "nas.core.address", "10.0.1.0/27",
                "nas.core.secret", "core-secret-0123456789",
                "nas.core.tacacs.key", "tacacs-key-0123456789",
                "nas.edge.address", "10.0.2.1"));
        m.putAll(more);
        return Config.of(m);
    }

    @Test
    void theNasChecksumFollowsTheSettingsNotTheSecrets() {
        LoadedReport report = new LoadedReport();
        String first = report.of(nas(Map.of()), null, 1_000).get("nas");
        assertThat(first).contains("\"entries\":2").contains("\"since\":\"1970-01-01T00:00:01Z\"");
        assertThat(first).doesNotContain("core-secret").doesNotContain("tacacs-key");

        String secretChanged = report.of(
                        nas(Map.of(
                                "nas.core.secret",
                                "another-secret-0123456789",
                                "nas.core.secret.previous",
                                "core-secret-0123456789")),
                        null,
                        2_000)
                .get("nas");
        assertThat(secretChanged)
                .as("a secret is left out, value and rotation alike")
                .isEqualTo(first);

        String moved = report.of(nas(Map.of("nas.edge.address", "10.0.2.2")), null, 3_000)
                .get("nas");
        assertThat(moved)
                .as("another setting: another checksum, since now")
                .doesNotContain(sha(first))
                .contains("\"since\":\"1970-01-01T00:00:03Z\"");
        assertThat(report.of(nas(Map.of("nas.edge.address", "10.0.2.2")), null, 9_000)
                        .get("nas"))
                .as("the same again: since stays")
                .isEqualTo(moved);
        assertThat(new LoadedReport().of(nas(Map.of()), null, 5_000).get("nas"))
                .as("another server with the same entries: the same checksum")
                .contains(sha(first));
    }

    @Test
    void theRulesFileIsReportedWithItsRefusal() {
        String ok =
                LoadedReport.tacacs(new TacacsRulesFile.Status("/etc/radiusward/tacacs.rules", 4, "ab12", 0, null, 0));
        assertThat(ok)
                .isEqualTo("{\"path\":\"/etc/radiusward/tacacs.rules\",\"rules\":4,\"sha256\":\"ab12\","
                        + "\"loadedAt\":\"1970-01-01T00:00:00Z\"}");
        String refused = LoadedReport.tacacs(new TacacsRulesFile.Status(
                "/r", 4, "ab12", 0, "tacacs.rules /r line 14: unknown command set port-opz", 60_000));
        assertThat(refused)
                .contains("\"refused\":\"tacacs.rules /r line 14: unknown command set port-opz\"")
                .contains("\"refusedAt\":\"1970-01-01T00:01:00Z\"");
        assertThat(new LoadedReport().of(null, null, 0))
                .as("nothing loaded: nothing reported")
                .isEmpty();
    }

    private static final java.util.regex.Pattern SHA = java.util.regex.Pattern.compile("\"sha256\":\"([0-9a-f]+)\"");

    private static String sha(String report) {
        java.util.regex.Matcher m = SHA.matcher(report); // found, not matched over the whole report
        return m.find() ? m.group(1) : "";
    }
}

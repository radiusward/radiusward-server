/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.testing.TestPki;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** What a TLS context reports it serves (ADR 0076, C3): only what loaded, and why a change did not. */
class TlsReportTest {

    @TempDir
    Path dir;

    @Test
    void aChangeThatDoesNotLoadLeavesWhatItServesAndSaysWhy() throws Exception {
        TestPki pki = new TestPki(dir, "harbour");
        Path chain = Files.copy(pki.serverPem, dir.resolve("radsec.pem"));
        Path key = Files.copy(pki.serverKey, dir.resolve("radsec.key"));
        TlsCredentials c = new TlsCredentials(
                "radsec.",
                chain,
                key,
                pki.caPem,
                List.of(),
                TlsCredentials.Revocation.NONE,
                null,
                false,
                Duration.ofMillis(1),
                null);
        String first = CertificateCheck.sha256(pki.server.certificate());
        assertThat(c.loaded().chain())
                .extracting(CertificateCheck.Details::sha256)
                .containsExactly(first);
        assertThat(c.loaded().trusted())
                .extracting(CertificateCheck.Details::subject)
                .containsExactly("CN=harbour Test CA");
        assertThat(c.lastError()).isNull();

        TestPki.Issued other = pki.issue(
                "other.harbour.test",
                pki.ca,
                TestPki.KeyType.RSA,
                true,
                Instant.now().minusSeconds(60),
                Instant.now().plus(Duration.ofDays(9)));
        TestPki.writeChain(chain, other); // the new certificate, its key not yet: does not load
        Files.setLastModifiedTime(chain, FileTime.from(Instant.now().plusSeconds(5)));
        Thread.sleep(5);
        c.current();
        assertThat(c.loaded().chain())
                .as("it still serves the first one, and says so")
                .extracting(CertificateCheck.Details::sha256)
                .containsExactly(first);
        assertThat(c.subject()).isEqualTo("CN=radius.harbour.test");
        assertThat(c.lastError()).contains("is not the key of the certificate");
        assertThat(c.lastErrorAt()).isNotNull();

        TestPki.writeKey(key, other);
        Files.setLastModifiedTime(key, FileTime.from(Instant.now().plusSeconds(10)));
        Thread.sleep(5);
        c.current();
        assertThat(c.loaded().chain())
                .as("the renewal loads once its key is there")
                .extracting(CertificateCheck.Details::sha256)
                .containsExactly(CertificateCheck.sha256(other.certificate()));
        assertThat(c.lastError()).isNull();

        String report = TlsReport.of(Map.of("radsec:lounge", c), f -> f.equals(chain) ? "lounge" : null)
                .get("radsec:lounge");
        assertThat(report)
                .contains("\"use\":\"radsec:lounge\",\"family\":\"radsec\",\"virtualServer\":\"lounge\"")
                .contains("\"certificate\":\"db:lounge\"")
                .as("a stored certificate's key comes with it: no path")
                .doesNotContain("\"key\":")
                .contains("\"ca\":\"" + pki.caPem + "\"")
                .contains("\"revocation\":\"none\"")
                .contains("\"reloads\":1,\"reloadFailures\":1")
                .contains("\"sha256\":\"" + CertificateCheck.sha256(other.certificate()) + "\"")
                .doesNotContain("lastError");
        assertThat(TlsReport.of(Map.of("eap", c), f -> null).get("eap"))
                .as("a file's key: its path, never its content")
                .contains("\"certificate\":\"" + chain + "\",\"key\":\"" + key + "\"")
                .doesNotContain("PRIVATE KEY");
    }
}

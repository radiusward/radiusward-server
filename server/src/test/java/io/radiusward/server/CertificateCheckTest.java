/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.testing.TestPki;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** What a certificate given to the configuration database is, and what refuses it (ADR 0076). */
class CertificateCheckTest {

    @TempDir
    Path dir;

    private TestPki pki;
    private final Instant now = Instant.now();

    @BeforeEach
    void pki() throws Exception {
        pki = new TestPki(dir, "harbour");
    }

    private TestPki.Issued server(String name, TestPki.Issued issuer, long days) throws Exception {
        return pki.issue(
                name,
                issuer,
                TestPki.KeyType.EC,
                true,
                now.minus(1, ChronoUnit.HOURS),
                now.plus(days, ChronoUnit.DAYS));
    }

    private String pem(TestPki.Issued... chain) throws Exception {
        return Files.readString(TestPki.writeChain(Files.createTempFile(dir, "chain", ".pem"), chain));
    }

    private String key(TestPki.Issued issued) throws Exception {
        return Files.readString(TestPki.writeKey(Files.createTempFile(dir, "key", ".pem"), issued));
    }

    @Test
    void aCertificateWithItsIntermediateIsReadInFullAndMayBeStored() throws Exception {
        TestPki.Issued leaf = server("radius.harbour.example", pki.intermediate(), 200);
        CertificateCheck.Result r = CertificateCheck.server(pem(leaf, pki.intermediate()), key(leaf), now);
        assertThat(r.refusals()).as("nothing refuses it").isEmpty();
        assertThat(r.warnings()).as("nothing to warn of").isEmpty();
        assertThat(r.certificates()).hasSize(2);
        assertThat(r.endsAtRoot()).as("the root is not sent: devices hold it").isFalse();
        CertificateCheck.Details d = r.first();
        assertThat(d.subject()).isEqualTo("CN=radius.harbour.example");
        assertThat(d.issuer()).isEqualTo(r.certificates().get(1).subject());
        assertThat(d.names()).containsExactly("DNS:radius.harbour.example");
        assertThat(d.uses()).contains(CertificateCheck.SERVER_AUTH);
        assertThat(d.keyType()).isEqualTo("EC");
        assertThat(d.keyBits()).isEqualTo(256);
        assertThat(d.ca()).isFalse();
        assertThat(r.certificates().get(1).ca()).isTrue();
        assertThat(d.sha256()).matches("([0-9A-F]{2}:){31}[0-9A-F]{2}");
        assertThat(d.notAfter()).isAfter(now.plus(199, ChronoUnit.DAYS));
    }

    @Test
    void whatWouldFailOnADeviceOrTheServerRefusesIt() throws Exception {
        TestPki.Issued leaf = server("radius.harbour.example", pki.intermediate(), 200);
        TestPki.Issued other = server("other.harbour.example", pki.ca, 200);
        assertThat(CertificateCheck.server(pem(leaf, pki.intermediate()), key(other), now)
                        .refusals())
                .as("another certificate's key")
                .anySatisfy(p -> assertThat(p.field() + ": " + p.message()).startsWith("key: is not the key of"));
        assertThat(CertificateCheck.server(pem(pki.intermediate(), leaf), key(leaf), now)
                        .refusals())
                .as("the chain in the wrong order")
                .anySatisfy(p -> assertThat(p.message()).contains("the certificate first, then each issuer"));
        TestPki.Issued expired = pki.issue(
                "old.harbour.example",
                pki.ca,
                TestPki.KeyType.EC,
                true,
                now.minus(400, ChronoUnit.DAYS),
                now.minus(1, ChronoUnit.DAYS));
        assertThat(CertificateCheck.server(pem(expired), key(expired), now).refusals())
                .as("expired")
                .anySatisfy(p -> assertThat(p.message()).contains("expired on"));
        TestPki.Issued client = pki.client("laptop-7");
        assertThat(CertificateCheck.server(pem(client), key(client), now).refusals())
                .as("a client certificate")
                .anySatisfy(p -> assertThat(p.message()).contains("leaves out server authentication"));
        assertThat(CertificateCheck.server("not a certificate", key(leaf), now).refusals())
                .as("no PEM")
                .anySatisfy(p -> assertThat(p.field()).isEqualTo("pem"));
        assertThat(CertificateCheck.server(pem(leaf), null, now).refusals())
                .as("no key")
                .anySatisfy(p -> assertThat(p.field()).isEqualTo("key"));
        assertThat(CertificateCheck.server(pem(leaf), "-----BEGIN RSA PRIVATE KEY-----\nAA==\n", now)
                        .refusals())
                .as("a key in another format, with how to convert it")
                .anySatisfy(p -> assertThat(p.message()).contains("openssl pkcs8"));
    }

    @Test
    void whatSomeDevicesRefuseIsSaidWithoutRefusingIt() throws Exception {
        TestPki.Issued alone = server("radius.harbour.example", pki.intermediate(), 200);
        CertificateCheck.Result r = CertificateCheck.server(pem(alone), key(alone), now);
        assertThat(r.refusals()).isEmpty();
        assertThat(r.warnings())
                .as("the intermediate left out")
                .anySatisfy(w -> assertThat(w).startsWith("only the certificate: if CN=harbour Test CA Intermediate"));
        TestPki.Issued long_ = server("long.harbour.example", pki.ca, 400);
        assertThat(CertificateCheck.server(pem(long_), key(long_), now).warnings())
                .anySatisfy(w -> assertThat(w).contains("Apple devices refuse"));
        TestPki.Issued soon = server("soon.harbour.example", pki.ca, 10);
        assertThat(CertificateCheck.server(pem(soon), key(soon), now).warnings())
                .anySatisfy(w -> assertThat(w).contains("expires within 30 days"));
    }

    @Test
    void aCaIsCaCertificatesOnlyAndHasNoKey() throws Exception {
        CertificateCheck.Result ca = CertificateCheck.ca(pem(pki.intermediate(), pki.ca), now);
        assertThat(ca.refusals()).isEmpty();
        assertThat(ca.endsAtRoot()).isTrue();
        assertThat(ca.certificates()).extracting(CertificateCheck.Details::ca).containsExactly(true, true);
        assertThat(CertificateCheck.ca(pem(pki.server), now).refusals())
                .anySatisfy(p -> assertThat(p.message()).endsWith("is not a CA certificate"));
        assertThatThrownBy(() -> ConfigWrites.checkCertificate("ca", pem(pki.ca), key(pki.server)))
                .isInstanceOf(ConfigWrites.Refused.class)
                .hasMessageContaining("a CA is stored without a key");
        assertThatThrownBy(() -> ConfigWrites.checkCertificate("client", pem(pki.ca), null))
                .isInstanceOf(ConfigWrites.Refused.class)
                .hasMessageContaining("server or ca");
    }
}

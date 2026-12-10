/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertPathValidator;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The test CA's certificates are what they claim: key types, validity, chains through an intermediate CA. */
class TestPkiTest {

    @TempDir
    Path dir;

    private static void validate(TestPki pki, X509Certificate... chain) throws Exception {
        CertificateFactory f = CertificateFactory.getInstance("X.509");
        PKIXParameters p = new PKIXParameters(Set.of(new TrustAnchor(pki.ca.certificate(), null)));
        p.setRevocationEnabled(false);
        CertPathValidator.getInstance("PKIX").validate(f.generateCertPath(List.of(chain)), p);
    }

    @Test
    void certificatesWithRsaOrEcKeysChainToTheCa() throws Exception {
        TestPki pki = new TestPki(dir, "keys");
        TestPki.Issued rsa = pki.client("rsa-1", TestPki.KeyType.RSA);
        TestPki.Issued ec = pki.client("ec-1", TestPki.KeyType.EC);
        assertThat(rsa.certificate().getPublicKey().getAlgorithm()).isEqualTo("RSA");
        assertThat(ec.certificate().getPublicKey().getAlgorithm()).isEqualTo("EC");
        validate(pki, rsa.certificate());
        validate(pki, ec.certificate());
    }

    @Test
    void anIntermediateCaIssuesWhatChainsToTheRootOnlyThroughIt() throws Exception {
        TestPki pki = new TestPki(dir, "chain");
        TestPki.Issued intermediate = pki.intermediate();
        assertThat(pki.intermediate()).as("made once").isSameAs(intermediate);
        assertThat(intermediate.certificate().getBasicConstraints()).as("a CA").isNotNegative();
        Instant now = Instant.now();
        TestPki.Issued server = pki.issue(
                "radius.chain.test",
                intermediate,
                TestPki.KeyType.RSA,
                true,
                now.minus(1, ChronoUnit.HOURS),
                now.plus(1, ChronoUnit.DAYS));
        validate(pki, server.certificate(), intermediate.certificate());
        assertThatThrownBy(() -> validate(pki, server.certificate()))
                .as("without its intermediate")
                .isInstanceOf(CertPathValidatorException.class);

        Path pem = TestPki.writeChain(dir.resolve("chain.pem"), server, intermediate);
        try (var in = new ByteArrayInputStream(Files.readAllBytes(pem))) {
            List<java.security.cert.Certificate> read =
                    List.copyOf(CertificateFactory.getInstance("X.509").generateCertificates(in));
            assertThat(read)
                    .as("leaf first, then the intermediate")
                    .containsExactly(server.certificate(), intermediate.certificate());
        }
        assertThat(Files.readString(TestPki.writeKey(dir.resolve("server.key"), server)))
                .startsWith("-----BEGIN PRIVATE KEY-----");
    }

    @Test
    void certificatesOutsideTheirValidityAreSaidToBe() throws Exception {
        TestPki pki = new TestPki(dir, "validity");
        Instant now = Instant.now();
        TestPki.Issued expired = pki.issue(
                "old-1",
                pki.ca,
                TestPki.KeyType.EC,
                false,
                now.minus(10, ChronoUnit.DAYS),
                now.minus(1, ChronoUnit.DAYS));
        TestPki.Issued future = pki.issue(
                "new-1",
                pki.ca,
                TestPki.KeyType.EC,
                false,
                now.plus(1, ChronoUnit.DAYS),
                now.plus(10, ChronoUnit.DAYS));
        assertThatThrownBy(expired.certificate()::checkValidity).isInstanceOf(CertificateExpiredException.class);
        assertThatThrownBy(future.certificate()::checkValidity).isInstanceOf(CertificateNotYetValidException.class);
    }

    @Test
    void aClientContextPresentsItsWholeChain() throws Exception {
        TestPki pki = new TestPki(dir, "context");
        TestPki.Issued leaf = pki.issue(
                "nas-1",
                pki.intermediate(),
                TestPki.KeyType.EC,
                false,
                Instant.now().minus(1, ChronoUnit.HOURS),
                Instant.now().plus(1, ChronoUnit.DAYS));
        var context = TestPki.chainContext(List.of(leaf, pki.intermediate()), pki.ca, "TLS");
        assertThat(context.getProtocol()).isEqualTo("TLS");
    }
}

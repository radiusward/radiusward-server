/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.security.cert.CertPathBuilderException;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertPathValidatorException.BasicReason;
import java.security.cert.CertificateException;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLHandshakeException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class TlsFailureTest {

    @ParameterizedTest
    @CsvSource({
        "unknown_ca, server certificate refused by the device",
        "bad_certificate, server certificate refused by the device",
        "certificate_unknown, server certificate refused by the device",
        "certificate_expired, server certificate refused by the device",
        "handshake_failure, TLS handshake failed",
        "protocol_version, TLS handshake failed",
        "access_denied, TLS handshake failed"
    })
    void theDevicesAlert(String alert, String reason) {
        assertThat(TlsFailure.of(new SSLHandshakeException("(" + alert + ") Received fatal alert: " + alert)))
                .isEqualTo(reason);
        assertThat(TlsFailure.of(new SSLException("Received fatal alert: " + alert)))
                .isEqualTo(reason);
    }

    @Test
    void whatTheCertificatesCheckFound() {
        assertThat(TlsFailure.of(caused(new CertPathBuilderException("unable to find valid certification path"))))
                .isEqualTo(TlsFailure.UNKNOWN_CA);
        for (var e : java.util.Map.of(
                        BasicReason.REVOKED, TlsFailure.REVOKED,
                        BasicReason.EXPIRED, TlsFailure.EXPIRED,
                        BasicReason.NOT_YET_VALID, TlsFailure.NOT_YET_VALID,
                        BasicReason.UNDETERMINED_REVOCATION_STATUS, TlsFailure.REVOCATION_UNKNOWN,
                        BasicReason.INVALID_SIGNATURE, TlsFailure.REFUSED)
                .entrySet()) {
            assertThat(TlsFailure.of(caused(new CertPathValidatorException("x", null, null, -1, e.getKey()))))
                    .isEqualTo(e.getValue());
        }
        assertThat(TlsFailure.of(caused(new CertPathBuilderException(
                        "no path", new CertPathValidatorException("x", null, null, -1, BasicReason.REVOKED)))))
                .as("the cause below says more")
                .isEqualTo(TlsFailure.REVOKED);
    }

    @Test
    void anythingElse() {
        assertThat(TlsFailure.of(new SSLException((String) null))).isEqualTo(TlsFailure.HANDSHAKE);
        assertThat(TlsFailure.of(new SSLException("incomplete TLS record from the peer")))
                .isEqualTo(TlsFailure.HANDSHAKE);
        SSLException loop = new SSLException("a");
        loop.initCause(new SSLException("b", loop));
        assertThat(TlsFailure.of(loop)).as("ends").isEqualTo(TlsFailure.HANDSHAKE);
    }

    private static SSLException caused(Exception why) {
        return new SSLHandshakeException("PKIX path validation failed", new CertificateException(why));
    }
}

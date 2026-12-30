/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.security.cert.CertPathBuilderException;
import java.security.cert.CertPathValidatorException;
import java.security.cert.CertPathValidatorException.BasicReason;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateNotYetValidException;
import java.security.cert.CertificateRevokedException;
import java.util.Locale;
import javax.net.ssl.SSLException;

/**
 * Why a TLS handshake inside EAP failed, for the authentication log and the metrics' cause (ADR 0058): one of a few
 * fixed texts. The trace has the JDK's own words.
 */
final class TlsFailure {

    static final String REVOKED = "client certificate revoked";
    static final String EXPIRED = "client certificate expired";
    static final String NOT_YET_VALID = "client certificate not valid yet";
    static final String REVOCATION_UNKNOWN = "client certificate's revocation status unknown";
    static final String UNKNOWN_CA = "client certificate of an unknown CA";
    static final String REFUSED = "client certificate not accepted";
    static final String MISSING = "no client certificate";
    static final String OTHER_NAME = "identity is not a name of the client certificate";
    static final String SERVER_CERTIFICATE = "server certificate refused by the device";
    static final String HANDSHAKE = "TLS handshake failed";

    private static final String ALERT = "received fatal alert: ";

    private TlsFailure() {}

    static String of(SSLException e) {
        String text = e.getMessage() == null ? "" : e.getMessage().toLowerCase(Locale.ROOT);
        int alert = text.indexOf(ALERT);
        if (alert >= 0) { // the device's words
            String name = text.substring(alert + ALERT.length());
            return name.contains("certificate") || name.startsWith("unknown_ca") ? SERVER_CERTIFICATE : HANDSHAKE;
        }
        if (text.contains("empty client certificate chain")) {
            return MISSING;
        }
        String found = null;
        int depth = 0;
        for (Throwable t = e; t != null && depth < 16; t = t.getCause(), depth++) { // the innermost knows best
            String here = certificate(t);
            if (here != null && (found == null || !here.equals(REFUSED))) {
                found = here;
            }
        }
        return found != null ? found : HANDSHAKE;
    }

    private static String certificate(Throwable t) {
        if (t instanceof CertificateRevokedException) {
            return REVOKED;
        }
        if (t instanceof CertificateExpiredException) {
            return EXPIRED;
        }
        if (t instanceof CertificateNotYetValidException) {
            return NOT_YET_VALID;
        }
        if (t instanceof CertPathBuilderException) {
            return UNKNOWN_CA; // no path to a CA of auth.eap.tls.ca
        }
        if (t instanceof CertPathValidatorException v) {
            if (v.getReason() == BasicReason.REVOKED) {
                return REVOKED;
            }
            if (v.getReason() == BasicReason.EXPIRED) {
                return EXPIRED;
            }
            if (v.getReason() == BasicReason.NOT_YET_VALID) {
                return NOT_YET_VALID;
            }
            if (v.getReason() == BasicReason.UNDETERMINED_REVOCATION_STATUS) {
                return REVOCATION_UNKNOWN;
            }
            return REFUSED;
        }
        return t instanceof java.security.cert.CertificateException ? REFUSED : null;
    }
}

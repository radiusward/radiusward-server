/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.units.Pem;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateParsingException;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import javax.security.auth.x500.X500Principal;

/**
 * What a certificate given to the configuration database is (ADR 0076), and whether it may be stored: a server
 * certificate's chain and key, or a CA's certificates. Refusals stop a write; warnings are said and do not.
 */
final class CertificateCheck {

    /** Server Authentication, the extended key use a server certificate needs when it lists any. */
    static final String SERVER_AUTH = "1.3.6.1.5.5.7.3.1";

    private static final String ANY_USE = "2.5.29.37.0";

    /** The longest validity Apple devices accept for a TLS server certificate. */
    static final Duration APPLE_LIMIT = Duration.ofDays(398);

    /** A certificate that expires sooner than this is warned about. */
    static final Duration SOON = Duration.ofDays(30);

    /** At most this much PEM text, for a chain or a CA bundle. */
    static final int MAX_PEM = 64 * 1024;

    private CertificateCheck() {}

    /** The two kinds a stored certificate has. */
    enum Kind {
        /** A chain and its private key, shown to devices. */
        SERVER("server"),
        /** CA certificates devices' certificates must chain to. */
        CA("ca");

        final String text;

        Kind(String text) {
            this.text = text;
        }

        /** The kind named {@code text}; {@code null} for another. */
        static Kind of(String text) {
            for (Kind k : values()) {
                if (k.text.equals(text)) {
                    return k;
                }
            }
            return null;
        }
    }

    /** One certificate as read. */
    record Details(
            String subject,
            String issuer,
            List<String> names,
            String keyType,
            int keyBits,
            List<String> uses,
            boolean ca,
            String serial,
            String sha256,
            Instant notBefore,
            Instant notAfter) {}

    /**
     * What was read and what it means.
     *
     * @param certificates every certificate, in the order given (a server certificate's chain: the certificate first)
     * @param endsAtRoot whether the last one is self-signed (a root); otherwise devices must trust its issuer
     * @param refusals why it may not be stored: field ({@code pem}, {@code key}) and message; empty when it may
     */
    record Result(
            Kind kind,
            List<Details> certificates,
            boolean endsAtRoot,
            List<ConfigWrites.Problem> refusals,
            List<String> warnings) {

        boolean refused() {
            return !refusals.isEmpty();
        }

        /** The certificate shown to devices (a server certificate) or the first CA; {@code null} when none was read. */
        Details first() {
            return certificates.isEmpty() ? null : certificates.getFirst();
        }
    }

    /** A server certificate: its chain {@code pem} (the certificate first) and its unencrypted PKCS#8 {@code key}. */
    static Result server(String pem, String key, Instant now) {
        List<ConfigWrites.Problem> refusals = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        List<X509Certificate> chain = read(pem, refusals);
        if (key == null || key.isBlank()) {
            refusals.add(new ConfigWrites.Problem("key", "the private key of the certificate, PEM, required"));
        }
        if (chain.isEmpty()) {
            return new Result(Kind.SERVER, List.of(), false, refusals, warnings);
        }
        X509Certificate leaf = chain.getFirst();
        if (key != null && !key.isBlank()) {
            try {
                PrivateKey privateKey = Pem.privateKeyOf(key, "the key");
                if (!matches(privateKey, leaf.getPublicKey())) {
                    refusals.add(new ConfigWrites.Problem(
                            "key", "is not the key of " + name(leaf.getSubjectX500Principal())));
                }
            } catch (IllegalArgumentException e) {
                refusals.add(new ConfigWrites.Problem("key", e.getMessage()));
            }
        }
        order(chain, refusals);
        valid(leaf, now, refusals);
        List<String> uses = uses(leaf);
        if (!uses.isEmpty() && !uses.contains(SERVER_AUTH) && !uses.contains(ANY_USE)) {
            refusals.add(new ConfigWrites.Problem(
                    "pem", "its extended key use leaves out server authentication (" + SERVER_AUTH + ")"));
        }
        if (names(leaf).stream().noneMatch(n -> n.startsWith("DNS:"))) {
            warnings.add("no DNS name in its subject alternative names: many devices check only those");
        }
        boolean root = selfSigned(chain.getLast());
        if (chain.size() == 1 && !root) {
            warnings.add("only the certificate: if " + name(leaf.getIssuerX500Principal())
                    + " is an intermediate CA, add it after the certificate, or devices that trust only the root"
                    + " refuse it");
        }
        if (chain.size() == 1 && root) {
            warnings.add("self-signed: each device must trust this certificate itself");
        }
        Duration validity = Duration.between(
                leaf.getNotBefore().toInstant(), leaf.getNotAfter().toInstant());
        if (validity.compareTo(APPLE_LIMIT) > 0) {
            warnings.add("valid for " + validity.toDays() + " days: Apple devices refuse a TLS server certificate"
                    + " valid for more than " + APPLE_LIMIT.toDays());
        }
        PublicKey publicKey = leaf.getPublicKey();
        if (publicKey instanceof RSAPublicKey rsa && rsa.getModulus().bitLength() < 2048) {
            warnings.add("an RSA key of " + rsa.getModulus().bitLength() + " bits: devices expect at least 2048");
        }
        expiresSoon(leaf, now, warnings);
        return new Result(Kind.SERVER, details(chain), root, refusals, warnings);
    }

    /** A CA: one or more CA certificates in {@code pem}. */
    static Result ca(String pem, Instant now) {
        List<ConfigWrites.Problem> refusals = new ArrayList<>();
        List<String> warnings = new ArrayList<>();
        List<X509Certificate> cas = read(pem, refusals);
        for (X509Certificate c : cas) {
            if (c.getBasicConstraints() < 0) {
                refusals.add(new ConfigWrites.Problem(
                        "pem", name(c.getSubjectX500Principal()) + " is not a CA certificate"));
            }
            valid(c, now, refusals);
            expiresSoon(c, now, warnings);
        }
        return new Result(Kind.CA, details(cas), !cas.isEmpty() && selfSigned(cas.getLast()), refusals, warnings);
    }

    private static List<X509Certificate> read(String pem, List<ConfigWrites.Problem> refusals) {
        if (pem == null || pem.isBlank()) {
            refusals.add(new ConfigWrites.Problem("pem", "the certificates, PEM, required"));
            return List.of();
        }
        if (pem.length() > MAX_PEM) {
            refusals.add(new ConfigWrites.Problem("pem", "at most " + MAX_PEM / 1024 + " KiB"));
            return List.of();
        }
        List<X509Certificate> out = new ArrayList<>();
        try {
            for (Certificate c : Pem.certificatesOf(pem)) {
                if (c instanceof X509Certificate x509) {
                    out.add(x509);
                }
            }
        } catch (GeneralSecurityException e) {
            refusals.add(new ConfigWrites.Problem("pem", "not PEM certificates: " + e.getMessage()));
            return List.of();
        }
        if (out.isEmpty()) {
            refusals.add(new ConfigWrites.Problem("pem", "no certificate (BEGIN CERTIFICATE) in it"));
        }
        return out;
    }

    /** Each certificate of a chain must be issued by the next. */
    private static void order(List<X509Certificate> chain, List<ConfigWrites.Problem> refusals) {
        for (int i = 0; i + 1 < chain.size(); i++) {
            X509Certificate c = chain.get(i);
            X509Certificate next = chain.get(i + 1);
            if (!c.getIssuerX500Principal().equals(next.getSubjectX500Principal()) || !signedBy(c, next)) {
                refusals.add(new ConfigWrites.Problem(
                        "pem",
                        "certificate " + (i + 2) + " (" + name(next.getSubjectX500Principal()) + ") did not issue"
                                + " certificate " + (i + 1) + " (" + name(c.getSubjectX500Principal())
                                + "): the certificate first, then each issuer"));
                return;
            }
        }
    }

    private static void valid(X509Certificate c, Instant now, List<ConfigWrites.Problem> refusals) {
        if (c.getNotAfter().toInstant().isBefore(now)) {
            refusals.add(new ConfigWrites.Problem(
                    "pem",
                    name(c.getSubjectX500Principal()) + " expired on "
                            + c.getNotAfter().toInstant()));
        } else if (c.getNotBefore().toInstant().isAfter(now)) {
            refusals.add(new ConfigWrites.Problem(
                    "pem",
                    name(c.getSubjectX500Principal()) + " is not valid before "
                            + c.getNotBefore().toInstant()));
        }
    }

    private static void expiresSoon(X509Certificate c, Instant now, List<String> warnings) {
        Instant end = c.getNotAfter().toInstant();
        if (end.isAfter(now) && end.isBefore(now.plus(SOON))) {
            warnings.add(name(c.getSubjectX500Principal()) + " expires within " + SOON.toDays() + " days, on " + end);
        }
    }

    /** What each certificate of {@code chain} is. */
    static List<Details> details(List<X509Certificate> chain) {
        List<Details> out = new ArrayList<>();
        for (X509Certificate c : chain) {
            PublicKey k = c.getPublicKey();
            int bits = k instanceof RSAPublicKey rsa
                    ? rsa.getModulus().bitLength()
                    : k instanceof ECPublicKey ec ? ec.getParams().getOrder().bitLength() : 0;
            out.add(new Details(
                    name(c.getSubjectX500Principal()),
                    name(c.getIssuerX500Principal()),
                    names(c),
                    k.getAlgorithm(),
                    bits,
                    uses(c),
                    c.getBasicConstraints() >= 0,
                    HexFormat.ofDelimiter(":")
                            .withUpperCase()
                            .formatHex(c.getSerialNumber().toByteArray()),
                    sha256(c),
                    c.getNotBefore().toInstant(),
                    c.getNotAfter().toInstant()));
        }
        return List.copyOf(out);
    }

    /** The SHA-256 fingerprint of a certificate, as devices and MDM profiles show it ({@code 9B:2E:...}). */
    static String sha256(X509Certificate c) {
        try {
            return HexFormat.ofDelimiter(":")
                    .withUpperCase()
                    .formatHex(MessageDigest.getInstance("SHA-256").digest(c.getEncoded()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SHA-256 is part of every JDK", e);
        }
    }

    /** Its subject alternative names, as {@code DNS:radius.example.org}, {@code IP:192.0.2.1}, {@code URI:...}. */
    private static List<String> names(X509Certificate c) {
        List<String> out = new ArrayList<>();
        try {
            var all = c.getSubjectAlternativeNames();
            if (all != null) {
                for (List<?> n : all) {
                    String prefix = switch ((Integer) n.get(0)) {
                        case 1 -> "email:";
                        case 2 -> "DNS:";
                        case 6 -> "URI:";
                        case 7 -> "IP:";
                        default -> null;
                    };
                    if (prefix != null && n.get(1) instanceof String value) {
                        out.add(prefix + value);
                    }
                }
            }
        } catch (CertificateParsingException e) {
            // no names that can be read: none
        }
        return List.copyOf(out);
    }

    private static List<String> uses(X509Certificate c) {
        try {
            List<String> uses = c.getExtendedKeyUsage();
            return uses == null ? List.of() : List.copyOf(uses);
        } catch (CertificateParsingException e) {
            return List.of();
        }
    }

    private static boolean selfSigned(X509Certificate c) {
        return c.getIssuerX500Principal().equals(c.getSubjectX500Principal()) && signedBy(c, c);
    }

    private static boolean signedBy(X509Certificate c, X509Certificate issuer) {
        try {
            c.verify(issuer.getPublicKey());
            return true;
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    /** Whether the key signs what the public key verifies. */
    private static boolean matches(PrivateKey privateKey, PublicKey publicKey) {
        String algorithm = switch (privateKey.getAlgorithm()) {
            case "RSA" -> "SHA256withRSA";
            case "EC" -> "SHA256withECDSA";
            default -> privateKey.getAlgorithm(); // Ed25519, Ed448
        };
        byte[] probe = "radiusward key check".getBytes(StandardCharsets.US_ASCII);
        try {
            Signature sign = Signature.getInstance(algorithm);
            sign.initSign(privateKey);
            sign.update(probe);
            byte[] signature = sign.sign();
            Signature verify = Signature.getInstance(algorithm);
            verify.initVerify(publicKey);
            verify.update(probe);
            return verify.verify(signature);
        } catch (GeneralSecurityException e) {
            return false; // a key of another algorithm
        }
    }

    private static String name(X500Principal p) {
        return p.getName(X500Principal.RFC2253);
    }
}

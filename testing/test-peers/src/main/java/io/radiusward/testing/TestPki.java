/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import com.sun.net.httpserver.HttpServer;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Set;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERUTF8String;
import org.bouncycastle.asn1.ocsp.OCSPObjectIdentifiers;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.BasicOCSPResp;
import org.bouncycastle.cert.ocsp.BasicOCSPRespBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.cert.ocsp.CertificateStatus;
import org.bouncycastle.cert.ocsp.OCSPReq;
import org.bouncycastle.cert.ocsp.OCSPRespBuilder;
import org.bouncycastle.cert.ocsp.Req;
import org.bouncycastle.cert.ocsp.RespID;
import org.bouncycastle.cert.ocsp.RevokedStatus;
import org.bouncycastle.cert.ocsp.jcajce.JcaBasicOCSPRespBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;

/**
 * Test certificates (Bouncy Castle, test scope only): a CA, a server and client certificates, as PEM files. Also, for
 * what real PKIs do: RSA keys, an intermediate CA, and certificates outside their validity.
 */
public final class TestPki {

    public record Issued(KeyPair keys, X509Certificate certificate) {}

    /** The key of a certificate: EC P-256 (the default) or RSA 2048, as most enterprise PKIs and Windows use. */
    public enum KeyType {
        EC,
        RSA
    }

    private static final java.util.concurrent.atomic.AtomicLong SERIALS = new java.util.concurrent.atomic.AtomicLong();

    public final Issued ca;
    public final Issued server;
    public final Path caPem;
    public final Path serverPem;
    public final Path serverKey;

    public TestPki(Path dir, String name) throws Exception {
        ca = issue("CN=" + name + " Test CA", null, true, null);
        server = issue("CN=radius." + name + ".test", ca, false, KeyPurposeId.id_kp_serverAuth);
        caPem = write(
                dir.resolve(name + "-ca.pem"), "CERTIFICATE", ca.certificate().getEncoded());
        serverPem = write(
                dir.resolve(name + "-server.pem"),
                "CERTIFICATE",
                server.certificate().getEncoded());
        serverKey = write(
                dir.resolve(name + "-server.key"),
                "PRIVATE KEY",
                server.keys().getPrivate().getEncoded());
    }

    public Issued client(String commonName) throws Exception {
        return issue("CN=" + commonName, ca, false, KeyPurposeId.id_kp_clientAuth);
    }

    private Issued intermediate;

    /** An intermediate CA under this CA, made on first use: what it issues chains to {@link #ca} only through it. */
    public synchronized Issued intermediate() throws Exception {
        if (intermediate == null) {
            intermediate = issue("CN=" + subjectName(ca) + " Intermediate", ca, true, null);
        }
        return intermediate;
    }

    /**
     * A client or server certificate issued by {@code issuer} (this CA, {@link #intermediate()}, ...), with its own key
     * type and validity: one that has expired, or is not valid yet, is refused by a peer that checks it.
     */
    public Issued issue(
            String commonName, Issued issuer, KeyType keyType, boolean server, Instant notBefore, Instant notAfter)
            throws Exception {
        return issue(
                "CN=" + commonName,
                issuer,
                false,
                server ? KeyPurposeId.id_kp_serverAuth : KeyPurposeId.id_kp_clientAuth,
                keyType,
                notBefore,
                notAfter);
    }

    /** A client certificate of this CA with an RSA or EC key, valid now. */
    public Issued client(String commonName, KeyType keyType) throws Exception {
        Instant now = Instant.now();
        return issue(commonName, ca, keyType, false, now.minus(1, ChronoUnit.HOURS), now.plus(1, ChronoUnit.DAYS));
    }

    /** A certificate chain, leaf first, as one PEM file: what a server or client presents with an intermediate CA. */
    public static Path writeChain(Path file, Issued... chain) throws Exception {
        StringBuilder pem = new StringBuilder();
        for (Issued c : chain) {
            pem.append("-----BEGIN CERTIFICATE-----\n")
                    .append(Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                            .encodeToString(c.certificate().getEncoded()))
                    .append("\n-----END CERTIFICATE-----\n");
        }
        return java.nio.file.Files.writeString(file, pem);
    }

    /** A certificate's private key as an unencrypted PKCS#8 PEM file. */
    public static Path writeKey(Path file, Issued issued) throws Exception {
        return write(file, "PRIVATE KEY", issued.keys().getPrivate().getEncoded());
    }

    private static String subjectName(Issued issued) {
        String dn = issued.certificate().getSubjectX500Principal().getName();
        return dn.startsWith("CN=") ? dn.substring(3) : dn;
    }

    /** A client certificate with subject alternative names. */
    public Issued client(String commonName, GeneralName... alternativeNames) throws Exception {
        return issue("CN=" + commonName, ca, false, KeyPurposeId.id_kp_clientAuth, alternativeNames);
    }

    /** The Microsoft UPN otherName of a certificate's subject alternative names. */
    public static GeneralName upn(String upn) {
        return new GeneralName(GeneralName.otherName, new DERSequence(new ASN1Encodable[] {
            new ASN1ObjectIdentifier("1.3.6.1.4.1.311.20.2.3"), new DERTaggedObject(true, 0, new DERUTF8String(upn))
        }));
    }

    /** A CRL of this CA listing {@code revoked}, valid for a day. */
    public Path crl(Path file, Issued... revoked) throws Exception {
        Instant now = Instant.now();
        X509v2CRLBuilder b = new X509v2CRLBuilder(
                new X500Name(ca.certificate().getSubjectX500Principal().getName()),
                Date.from(now.minus(1, ChronoUnit.HOURS)));
        b.setNextUpdate(Date.from(now.plus(1, ChronoUnit.DAYS)));
        for (Issued r : revoked) {
            b.addCRLEntry(
                    r.certificate().getSerialNumber(),
                    Date.from(now.minus(1, ChronoUnit.MINUTES)),
                    CRLReason.keyCompromise);
        }
        X509CRLHolder crl = b.build(
                new JcaContentSignerBuilder("SHA256withECDSA").build(ca.keys().getPrivate()));
        return write(file, "X509 CRL", crl.getEncoded());
    }

    /**
     * An OCSP responder for this CA on localhost: responses signed by the CA, {@code revoked} serials revoked, all
     * others good. Answers GET and POST.
     */
    public HttpServer ocspResponder(Set<BigInteger> revoked) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try {
                byte[] body = exchange.getRequestMethod().equals("GET")
                        ? Base64.getDecoder()
                                .decode(java.net.URLDecoder.decode(
                                        exchange.getRequestURI().getRawPath().substring(1), StandardCharsets.US_ASCII))
                        : exchange.getRequestBody().readAllBytes();
                OCSPReq request = new OCSPReq(body);
                BasicOCSPRespBuilder b = new JcaBasicOCSPRespBuilder(
                        ca.certificate().getPublicKey(),
                        new JcaDigestCalculatorProviderBuilder().build().get(RespID.HASH_SHA1));
                Date now = new Date();
                for (Req r : request.getRequestList()) {
                    CertificateID id = r.getCertID();
                    CertificateStatus status = revoked.contains(id.getSerialNumber())
                            ? new RevokedStatus(new Date(now.getTime() - 60_000), CRLReason.keyCompromise)
                            : CertificateStatus.GOOD;
                    b.addResponse(id, status, now, new Date(now.getTime() + 3_600_000), null);
                }
                org.bouncycastle.asn1.x509.Extension nonce =
                        request.getExtension(OCSPObjectIdentifiers.id_pkix_ocsp_nonce);
                if (nonce != null) {
                    b.setResponseExtensions(new Extensions(nonce));
                }
                BasicOCSPResp basic = b.build(
                        new JcaContentSignerBuilder("SHA256withECDSA")
                                .build(ca.keys().getPrivate()),
                        new X509CertificateHolder[] {new JcaX509CertificateHolder(ca.certificate())},
                        now);
                byte[] out = new OCSPRespBuilder()
                        .build(OCSPRespBuilder.SUCCESSFUL, basic)
                        .getEncoded();
                exchange.getResponseHeaders().add("Content-Type", "application/ocsp-response");
                exchange.sendResponseHeaders(200, out.length);
                exchange.getResponseBody().write(out);
                ocspRequests.incrementAndGet();
            } catch (Exception e) {
                exchange.sendResponseHeaders(500, -1);
            } finally {
                exchange.close();
            }
        });
        server.start();
        return server;
    }

    public final java.util.concurrent.atomic.AtomicInteger ocspRequests =
            new java.util.concurrent.atomic.AtomicInteger();

    /**
     * A TLS or DTLS client context presenting a chain, leaf first, then its intermediate CAs, and trusting
     * {@code serverCa}.
     */
    public static SSLContext chainContext(List<Issued> chain, Issued serverCa, String protocol) throws Exception {
        KeyStore keys = KeyStore.getInstance("PKCS12");
        keys.load(null, null);
        X509Certificate[] certificates = chain.stream().map(Issued::certificate).toArray(X509Certificate[]::new);
        keys.setKeyEntry("client", chain.get(0).keys().getPrivate(), new char[0], certificates);
        return context(keys, serverCa, protocol);
    }

    /** A TLS client context: its certificate (or none) and trust in {@code serverCa}. */
    public static SSLContext clientContext(Issued client, Issued serverCa) throws Exception {
        return clientContext(client, serverCa, "TLS");
    }

    /** As above for {@code protocol} ({@code TLS} or {@code DTLS}). */
    public static SSLContext clientContext(Issued client, Issued serverCa, String protocol) throws Exception {
        KeyStore keys = KeyStore.getInstance("PKCS12");
        keys.load(null, null);
        if (client != null) {
            keys.setKeyEntry(
                    "client", client.keys().getPrivate(), new char[0], new X509Certificate[] {client.certificate()});
        }
        return context(keys, serverCa, protocol);
    }

    private static SSLContext context(KeyStore keys, Issued serverCa, String protocol) throws Exception {
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keys, new char[0]);
        KeyStore trust = KeyStore.getInstance("PKCS12");
        trust.load(null, null);
        trust.setCertificateEntry("ca", serverCa.certificate());
        TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        tmf.init(trust);
        SSLContext context = SSLContext.getInstance(protocol);
        context.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        return context;
    }

    private static Issued issue(
            String subject, Issued issuer, boolean isCa, KeyPurposeId purpose, GeneralName... alternativeNames)
            throws Exception {
        Instant now = Instant.now();
        return issue(
                subject,
                issuer,
                isCa,
                purpose,
                KeyType.EC,
                now.minus(1, ChronoUnit.HOURS),
                now.plus(1, ChronoUnit.DAYS),
                alternativeNames);
    }

    private static Issued issue(
            String subject,
            Issued issuer,
            boolean isCa,
            KeyPurposeId purpose,
            KeyType keyType,
            Instant notBefore,
            Instant notAfter,
            GeneralName... alternativeNames)
            throws Exception {
        KeyPair keys;
        if (keyType == KeyType.RSA) {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(2048);
            keys = g.generateKeyPair();
        } else {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"));
            keys = g.generateKeyPair();
        }
        Instant now = Instant.now();
        X500Name name = new X500Name(subject);
        X500Name issuerName = issuer == null
                ? name
                : new X500Name(issuer.certificate().getSubjectX500Principal().getName());
        JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(
                issuerName,
                BigInteger.valueOf(now.toEpochMilli()).shiftLeft(16).add(BigInteger.valueOf(SERIALS.incrementAndGet())),
                Date.from(notBefore),
                Date.from(notAfter),
                name,
                keys.getPublic());
        b.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
        if (purpose != null) {
            b.addExtension(Extension.extendedKeyUsage, false, new ExtendedKeyUsage(purpose));
        }
        if (alternativeNames.length > 0) {
            b.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(alternativeNames));
        }
        if (purpose == KeyPurposeId.id_kp_serverAuth) {
            b.addExtension(
                    Extension.subjectAlternativeName,
                    false,
                    new GeneralNames(new GeneralName(GeneralName.dNSName, subject.substring(3))));
        }
        KeyPair signer = issuer == null ? keys : issuer.keys();
        X509Certificate certificate = java.util.Objects.requireNonNull(
                new JcaX509CertificateConverter()
                        .getCertificate(b.build(new JcaContentSignerBuilder(
                                        signer.getPrivate().getAlgorithm().equals("RSA")
                                                ? "SHA256withRSA"
                                                : "SHA256withECDSA")
                                .build(signer.getPrivate()))),
                subject + ": no certificate");
        return new Issued(keys, certificate);
    }

    public static Path write(Path file, String type, byte[] der) throws Exception {
        String pem = "-----BEGIN " + type + "-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                        .encodeToString(der)
                + "\n-----END " + type + "-----\n";
        return Files.writeString(file, pem);
    }
}

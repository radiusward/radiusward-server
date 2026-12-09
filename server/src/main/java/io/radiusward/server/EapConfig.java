/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.eap.EapPacket;
import java.time.Duration;
import java.util.List;

/**
 * EAP on the RADIUS server ({@code auth.eap.*}, ADR 0026).
 *
 * @param methods the EAP methods offered, in order of preference ({@code auth.eap.methods}); a peer may ask for
 *     another of them with a Nak
 * @param timeout how long a conversation waits for the peer's next response
 * @param conversations conversations held at once; beyond it new ones are not answered
 * @param maxRounds round trips a conversation may take
 * @param tls the TLS side ({@code auth.eap.tls.*}), {@code null} without a certificate
 * @param peapInner the inner EAP types PEAP offers, first preferred ({@code auth.eap.peap.inner})
 * @param peapBinding PEAP crypto-binding ({@code auth.eap.peap.crypto.binding}, ADR 0032)
 * @param peapClientCertificate whether PEAP's TLS handshake requires a client certificate
 *     ({@code auth.eap.peap.client.certificate}, ADR 0039)
 * @param ttlsInner the EAP types TTLS offers when the client starts EAP inside, first preferred
 *     ({@code auth.eap.ttls.inner}, ADR 0040)
 * @param teapInner TEAP's inner methods, first preferred: EAP types, or {@link Teap#BASIC} for Basic-Password-Auth
 *     ({@code auth.eap.teap.inner}, ADR 0041)
 * @param teapAuthorityId TEAP's Authority-ID ({@code auth.eap.teap.authority.id})
 * @param teapIdentity the identity types TEAP asks for in turn ({@code auth.eap.teap.identity}); empty: any
 * @param pwdServerId EAP-pwd's server identity ({@code auth.eap.pwd.server.id}, ADR 0042)
 * @param sim EAP-SIM, EAP-AKA and EAP-AKA′ settings (ADR 0061)
 */
record EapConfig(
        List<String> methods,
        Duration timeout,
        int conversations,
        int maxRounds,
        EapTlsConfig tls,
        List<Integer> peapInner,
        Peap.Binding peapBinding,
        boolean peapClientCertificate,
        List<Integer> ttlsInner,
        List<Integer> teapInner,
        byte[] teapAuthorityId,
        List<Integer> teapIdentity,
        byte[] pwdServerId,
        SimConfig sim) {

    EapConfig(
            List<String> methods,
            Duration timeout,
            int conversations,
            int maxRounds,
            EapTlsConfig tls,
            List<Integer> peapInner,
            Peap.Binding peapBinding,
            boolean peapClientCertificate,
            List<Integer> ttlsInner,
            List<Integer> teapInner,
            byte[] teapAuthorityId,
            List<Integer> teapIdentity,
            byte[] pwdServerId) {
        this(
                methods,
                timeout,
                conversations,
                maxRounds,
                tls,
                peapInner,
                peapBinding,
                peapClientCertificate,
                ttlsInner,
                teapInner,
                teapAuthorityId,
                teapIdentity,
                pwdServerId,
                SimConfig.DEFAULT);
    }

    EapConfig(
            List<String> methods,
            Duration timeout,
            int conversations,
            int maxRounds,
            EapTlsConfig tls,
            List<Integer> peapInner,
            Peap.Binding peapBinding,
            boolean peapClientCertificate,
            List<Integer> ttlsInner) {
        this(
                methods,
                timeout,
                conversations,
                maxRounds,
                tls,
                peapInner,
                peapBinding,
                peapClientCertificate,
                ttlsInner,
                DEFAULT_TEAP_INNER,
                DEFAULT_AUTHORITY_ID,
                List.of(),
                DEFAULT_AUTHORITY_ID);
    }

    static final List<Integer> DEFAULT_TEAP_INNER = List.of(InnerEap.MS_CHAP_V2, InnerEap.GTC, InnerEap.MD5);
    static final byte[] DEFAULT_AUTHORITY_ID = "radiusward".getBytes(java.nio.charset.StandardCharsets.UTF_8);

    EapConfig(List<String> methods, Duration timeout, int conversations, int maxRounds, EapTlsConfig tls) {
        this(methods, timeout, conversations, maxRounds, tls, List.of(Peap.MS_CHAP_V2), Peap.Binding.OPTIONAL);
    }

    EapConfig(
            List<String> methods,
            Duration timeout,
            int conversations,
            int maxRounds,
            EapTlsConfig tls,
            List<Integer> peapInner,
            Peap.Binding peapBinding) {
        this(methods, timeout, conversations, maxRounds, tls, peapInner, peapBinding, false, DEFAULT_TTLS_INNER);
    }

    static final List<Integer> DEFAULT_TTLS_INNER = List.of(InnerEap.MS_CHAP_V2, InnerEap.GTC, InnerEap.MD5);

    static final List<String> KNOWN = List.of("md5", "tls", "peap", "ttls", "teap", "pwd", "sim", "aka", "aka-prime");

    static final EapConfig DEFAULT = new EapConfig(List.of("md5"), Duration.ofSeconds(30), 10_000, 50, null);

    static EapConfig from(Config config) {
        List<String> methods = config.choices("auth.eap.methods", List.of("md5"), KNOWN.toArray(String[]::new));
        int conversations = config.atLeast("auth.eap.conversations", 10_000, 1);
        EapTlsConfig tls = EapTlsConfig.from(config);
        if ((methods.contains("tls")
                        || methods.contains("peap")
                        || methods.contains("ttls")
                        || methods.contains("teap"))
                && tls == null) {
            throw new ConfigException(
                    "auth.eap.methods: tls, peap, ttls and teap need auth.eap.tls.certificate and auth.eap.tls.key");
        }
        boolean ca = !config.string("auth.eap.tls.ca", "").isBlank();
        requireCa(ca, methods.contains("tls"), "auth.eap.methods: tls");
        List<Integer> inner = codes(
                config,
                "auth.eap.peap.inner",
                List.of("mschapv2"),
                new String[] {"mschapv2", "gtc", "tls"},
                Peap.MS_CHAP_V2,
                Peap.GTC,
                EapTls.TYPE);
        requireCa(ca, inner.contains(EapTls.TYPE), "auth.eap.peap.inner: tls");
        Peap.Binding peapBinding =
                config.enumValue("auth.eap.peap.crypto.binding", Peap.Binding.class, Peap.Binding.OPTIONAL);
        boolean peapCertificate = config.bool("auth.eap.peap.client.certificate", false);
        requireCa(ca, peapCertificate, "auth.eap.peap.client.certificate:");
        List<Integer> ttlsInner = codes(
                config,
                "auth.eap.ttls.inner",
                List.of("mschapv2", "gtc", "md5"),
                new String[] {"mschapv2", "gtc", "md5"},
                InnerEap.MS_CHAP_V2,
                InnerEap.GTC,
                InnerEap.MD5);
        List<Integer> teapInner = codes(
                config,
                "auth.eap.teap.inner",
                List.of("mschapv2", "gtc", "md5"),
                new String[] {"mschapv2", "gtc", "md5", "tls", "basic"},
                InnerEap.MS_CHAP_V2,
                InnerEap.GTC,
                InnerEap.MD5,
                InnerEap.TLS,
                Teap.BASIC);
        if (teapInner.isEmpty()) {
            throw new ConfigException("auth.eap.teap.inner: at least one inner method");
        }
        requireCa(ca, teapInner.contains(InnerEap.TLS), "auth.eap.teap.inner: tls");
        List<Integer> teapIdentity = codes(
                config,
                "auth.eap.teap.identity",
                List.of(),
                new String[] {"user", "machine"},
                Teap.IDENTITY_USER,
                Teap.IDENTITY_MACHINE);
        if (teapIdentity.size() > 2 || teapIdentity.stream().distinct().count() != teapIdentity.size()) {
            throw new ConfigException("auth.eap.teap.identity: user, machine, or both once each");
        }
        byte[] pwdServerId =
                config.string("auth.eap.pwd.server.id", "radiusward").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        if (pwdServerId.length == 0 || pwdServerId.length > 253) {
            throw new ConfigException("auth.eap.pwd.server.id: 1 to 253 bytes");
        }
        byte[] authorityId = config.string("auth.eap.teap.authority.id", "radiusward")
                .getBytes(java.nio.charset.StandardCharsets.UTF_8);
        if (authorityId.length == 0 || authorityId.length > 255) {
            throw new ConfigException("auth.eap.teap.authority.id: 1 to 255 bytes");
        }
        return new EapConfig(
                List.copyOf(methods),
                config.duration("auth.eap.timeout", Duration.ofSeconds(30)),
                conversations,
                200, // a TLS handshake in small fragments takes many rounds
                tls,
                inner,
                peapBinding,
                peapCertificate,
                ttlsInner,
                teapInner,
                authorityId,
                teapIdentity,
                pwdServerId,
                SimConfig.from(config));
    }

    /** The EAP type number of a method name. */
    static int type(String method) {
        return switch (method) {
            case "md5" -> EapPacket.TYPE_MD5;
            case "tls" -> EapTls.TYPE;
            case "peap" -> Peap.TYPE;
            case "ttls" -> Ttls.TYPE;
            case "teap" -> Teap.TYPE;
            case "pwd" -> EapPwd.TYPE;
            case "sim" -> EapSim.TYPE;
            case "aka" -> EapAka.TYPE_AKA;
            case "aka-prime" -> EapAka.TYPE_AKA_PRIME;
            default -> -1;
        };
    }

    /**
     * A fresh method object for a conversation, or {@code null} for an unknown type.
     *
     * @param identity the peer's EAP identity
     */
    EapMethod create(int type, String identity) {
        return switch (type) {
            case EapPacket.TYPE_MD5 -> new EapMd5();
            case EapTls.TYPE -> tls == null ? null : new EapTls(tls, identity);
            case Peap.TYPE -> tls == null ? null : new Peap(tls, peapInner, peapBinding, peapClientCertificate);
            case Ttls.TYPE -> tls == null ? null : new Ttls(tls, ttlsInner);
            case Teap.TYPE -> tls == null ? null : new Teap(tls, teapInner, teapAuthorityId, teapIdentity);
            case EapPwd.TYPE -> new EapPwd(pwdServerId);
            case EapSim.TYPE -> new EapSim(identity, sim.identities());
            case EapAka.TYPE_AKA -> new EapAka(false, sim.networkName(), identity, sim.identities());
            case EapAka.TYPE_AKA_PRIME -> new EapAka(true, sim.networkName(), identity, sim.identities());
            default -> null;
        };
    }

    /**
     * Whether the outer identity needs no store entry: EAP-TLS, where the certificate is the credential (unless
     * {@code require.user}), and tunnels, whose outer identity is often anonymous and whose inner one is checked.
     */
    boolean outerOptional(int type) {
        return (type == EapTls.TYPE
                        && tls != null
                        && (!tls.requireUser() || tls.identity() == CertificateIdentity.Check.CERTIFICATE))
                || type == Peap.TYPE
                || type == Ttls.TYPE
                || type == Teap.TYPE
                || type == EapSim.TYPE // the IMSI is authorized once the method knows it (ADR 0061)
                || type == EapAka.TYPE_AKA
                || type == EapAka.TYPE_AKA_PRIME;
    }

    /** The codes of a list of names, each one of {@code names} and mapped to the code at the same place. */
    private static List<Integer> codes(Config config, String key, List<String> fallback, String[] names, int... codes) {
        List<Integer> result = new java.util.ArrayList<>();
        for (String name : config.choices(key, fallback, names)) {
            result.add(codes[java.util.Arrays.asList(names).indexOf(name)]);
        }
        return List.copyOf(result);
    }

    /** Client certificates are checked against auth.eap.tls.ca: what asks for them needs it. */
    private static void requireCa(boolean ca, boolean needed, String what) {
        if (needed && !ca) {
            throw new ConfigException(what + " needs auth.eap.tls.ca, the CAs of client certificates");
        }
    }
}

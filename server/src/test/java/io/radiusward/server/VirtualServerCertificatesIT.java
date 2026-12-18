/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.radiusward.client.RadiusClient;
import io.radiusward.client.Response;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.TestPki;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * ADR 0074: a virtual server with certificates of its own. Harbour's RadSec, DTLS and TACACS+ listeners present
 * harbour's certificate and trust only harbour's CA, so a tenant's devices never need the operator's CA and the
 * operator's never reach a tenant's port; {@code default}'s listeners stay as they were.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
class VirtualServerCertificatesIT {

    @TempDir
    static Path dir;

    /** default's CA and certificate. */
    static TestPki operator;
    /** harbour's own CA and certificate, unrelated to default's. */
    static TestPki harbour;
    /** harbour's renewed certificate, of a CA of its own again. */
    static TestPki renewal;

    @BeforeAll
    static void certificates() throws Exception {
        operator = new TestPki(dir, "radsec");
        harbour = new TestPki(dir, "harbour");
        renewal = new TestPki(dir, "renewal");
    }

    /** harbour's own TLS settings for {@code family} ({@code radsec.}, {@code tacacs.tls.}). */
    private static Map<String, String> ownTls(String family) {
        String own = "virtual-server.harbour." + family;
        return Map.of(
                own + "certificate", harbour.serverPem.toString(),
                own + "key", harbour.serverKey.toString(),
                own + "ca", harbour.caPem.toString());
    }

    @Test
    void radsecAndDtlsOfAVirtualServerPresentItsOwnCertificateAndTrustOnlyItsOwnCa() throws Exception {
        Path staff = Files.writeString(dir.resolve("staff"), "nemo    Cleartext-Password := \"arctangent\"\n");
        Map<String, String> settings = new HashMap<>(Map.of(
                "auth.stores",
                "staff",
                "auth.store.staff.type",
                "file",
                "auth.store.staff.path",
                staff.toString(),
                "auth.plugins.dir",
                dir.resolve("no-plugins").toString(),
                "auth.reject.delay",
                "0s",
                "radsec.enabled",
                "true",
                "radsec.port",
                "0",
                "radsec.certificate",
                operator.serverPem.toString(),
                "radsec.key",
                operator.serverKey.toString(),
                "radsec.ca",
                operator.caPem.toString()));
        settings.putAll(Map.of(
                "radsec.dtls.enabled", "true",
                "radsec.dtls.port", "0",
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII),
                "nas.local.radsec", "true",
                "nas.local.dtls", "true",
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.auth.port", "0",
                "virtual-server.harbour.radsec.port", "0",
                "virtual-server.harbour.dtls.port", "0"));
        settings.putAll(Map.of(
                "nas.venue.radsec", "true",
                "nas.venue.radsec.identity", "venue-1",
                "nas.venue.dtls", "true",
                "nas.venue.dtls.identity", "venue-1",
                "nas.venue.virtual-server", "harbour"));
        settings.putAll(ownTls("radsec."));
        Config config = Config.of(settings);
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        ServerConfig server =
                UdpAgentTest.config(Duration.ZERO, 1024, dir.resolve("aeron").toString());
        try (RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(config, auth))
                .radsec(RadsecConfig.from(config, "127.0.0.1"))
                .virtualServers(VirtualServers.from(config, "127.0.0.1", server.listenPort(), 0))
                .start()) {
            int harbourRadsec = radius.streamPort("harbour", "radsec");
            int harbourDtls = radius.streamPort("harbour", "dtls");

            // harbour's device, trusting harbour's CA only: served on harbour's ports
            assertThat(radsec(harbourRadsec, harbour.client("venue-1"), harbour))
                    .as("harbour's certificate, harbour's device")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(dtls(harbourDtls, harbour.client("venue-1"), harbour))
                    .as("over DTLS too")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            // a device of the operator's CA is not trusted on harbour's port, whatever it trusts
            assertThat(radsec(harbourRadsec, operator.client("venue-1"), harbour))
                    .as("a client certificate harbour's CA did not sign")
                    .isEqualTo(-1);
            // a NAS that trusts only the operator's CA does not accept harbour's certificate
            assertThat(radsec(harbourRadsec, harbour.client("venue-1"), operator))
                    .as("harbour's port does not present default's certificate")
                    .isEqualTo(-1);
            // default's port as before: default's certificate and CA
            assertThat(radsec(radius.radsecPort(), operator.client("nas-1"), operator))
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(radsec(radius.radsecPort(), harbour.client("venue-1"), harbour))
                    .as("harbour's CA is harbour's only")
                    .isEqualTo(-1);

            assertThat(radius.metrics())
                    .contains(
                            "radiusward_tls_certificate_expiry_timestamp_seconds{server=\"1\",use=\"radsec:harbour\"}")
                    .contains("radiusward_tls_certificate_expiry_timestamp_seconds{server=\"1\",use=\"radsec\"}")
                    .contains("radiusward_server_radsec_tls_reloads_total{server=\"1\",use=\"radsec:harbour\","
                            + "result=\"loaded\"} 0");

            // S3: a reload gives harbour a new certificate and CA; open connections keep their session
            TlsCredentials before = radius.radsecAgent().credentialsOf(harbourIndex(radius));
            radius.reload(Config.of(settings));
            assertThat(radius.radsecAgent().credentialsOf(harbourIndex(radius)))
                    .as("settings unchanged: the same credentials, as loaded")
                    .isSameAs(before);
            try (RadiusClient open = RadiusClient.radsec(
                            new java.net.InetSocketAddress("127.0.0.1", harbourRadsec),
                            TestPki.clientContext(harbour.client("venue-1"), harbour.ca, "TLSv1.3"))
                    .timeout(Duration.ofMillis(1_500))
                    .retries(0)) {
                assertThat(open.pap("nemo", "arctangent").map(Response::code)).contains(RadiusCode.ACCESS_ACCEPT);

                Map<String, String> renewed = new HashMap<>(settings);
                renewed.put("virtual-server.harbour.radsec.certificate", renewal.serverPem.toString());
                renewed.put("virtual-server.harbour.radsec.key", renewal.serverKey.toString());
                renewed.put("virtual-server.harbour.radsec.ca", renewal.caPem.toString());
                radius.reload(Config.of(renewed));

                assertThat(radsec(harbourRadsec, renewal.client("venue-1"), renewal))
                        .as("a new connection: the new certificate and CA")
                        .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                assertThat(radsec(harbourRadsec, harbour.client("venue-1"), harbour))
                        .as("the old CA's devices are no longer trusted, nor the old certificate presented")
                        .isEqualTo(-1);
                assertThat(open.pap("nemo", "arctangent").map(Response::code))
                        .as("the connection open before keeps its session (a new one would not trust the renewal)")
                        .contains(RadiusCode.ACCESS_ACCEPT);
                assertThat(radsec(radius.radsecPort(), operator.client("nas-1"), operator))
                        .as("default's unchanged")
                        .isEqualTo(RadiusCode.ACCESS_ACCEPT);

                // a certificate that does not load fails the whole reload: nothing changes
                Map<String, String> broken = new HashMap<>(renewed);
                broken.put(
                        "virtual-server.harbour.radsec.key",
                        dir.resolve("missing.key").toString());
                broken.put("nas.local.secret", "a-reload-that-must-not-apply");
                assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> radius.reload(Config.of(broken))))
                        .isNotNull();
                assertThat(radsec(harbourRadsec, renewal.client("venue-1"), renewal))
                        .as("the renewal still in use")
                        .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                assertThat(radius.registry().clients().stream()
                                .filter(c -> c.name().equals("local"))
                                .findFirst()
                                .orElseThrow()
                                .secret())
                        .as("nor anything else of that reload")
                        .isEqualTo(AuthAgentTest.SECRET);

                // without its own certificate any more: default's
                Map<String, String> plain = new HashMap<>(renewed);
                plain.keySet()
                        .removeIf(k -> k.startsWith("virtual-server.harbour.radsec.")
                                && !k.equals("virtual-server.harbour.radsec.port"));
                radius.reload(Config.of(plain));
                assertThat(radsec(harbourRadsec, operator.client("venue-1"), operator))
                        .as("default's certificate and CA on harbour's port")
                        .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                assertThat(radius.metrics()).doesNotContain("use=\"radsec:harbour\"");
            }
        }
    }

    @Test
    void tacacsOverTlsOfAVirtualServerPresentsItsOwnCertificate() throws Exception {
        Map<String, String> settings = new HashMap<>(Map.of(
                "tacacs.enabled", "true",
                "tacacs.tls.port", "0",
                "tacacs.tls.certificate", operator.serverPem.toString(),
                "tacacs.tls.key", operator.serverKey.toString(),
                "tacacs.tls.ca", operator.caPem.toString(),
                "tacacs.auth.timeout", "500ms",
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", "radius-secret",
                "nas.local.tacacs", "true"));
        settings.putAll(Map.of(
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.tacacs.tls.port", "0",
                "nas.venue.tacacs", "true",
                "nas.venue.tacacs.identity", "venue-1",
                "nas.venue.virtual-server", "harbour"));
        settings.putAll(ownTls("tacacs.tls."));
        Config config = Config.of(settings);
        ServerConfig server = UdpAgentTest.config(
                Duration.ZERO, 1024, dir.resolve("aeron-tacacs").toString());
        try (RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                .tacacs(TacacsConfig.from(config, "127.0.0.1"))
                .virtualServers(VirtualServers.from(config, "127.0.0.1", server.listenPort(), -1))
                .start()) {
            int harbourTls = radius.streamPort("harbour", "tacacs-tls");
            assertThat(tacacs(harbourTls, harbour.client("venue-1"), harbour))
                    .as("harbour's certificate, harbour's device")
                    .isTrue();
            assertThat(tacacs(harbourTls, harbour.client("venue-1"), operator))
                    .as("not default's certificate")
                    .isFalse();
            assertThat(tacacs(radius.tacacsPort(true), operator.client("nas-1"), operator))
                    .as("default's port as before")
                    .isTrue();
            assertThat(radius.metrics())
                    .contains(
                            "radiusward_tls_certificate_expiry_timestamp_seconds{server=\"1\",use=\"tacacs:harbour\"}")
                    .contains("radiusward_server_tacacs_tls_reloads_total{server=\"1\",use=\"tacacs:harbour\","
                            + "result=\"failed\"} 0");

            // S3: renewed by a reload
            Map<String, String> renewed = new HashMap<>(settings);
            renewed.put("virtual-server.harbour.tacacs.tls.certificate", renewal.serverPem.toString());
            renewed.put("virtual-server.harbour.tacacs.tls.key", renewal.serverKey.toString());
            renewed.put("virtual-server.harbour.tacacs.tls.ca", renewal.caPem.toString());
            radius.reload(Config.of(renewed));
            assertThat(tacacs(harbourTls, renewal.client("venue-1"), renewal))
                    .as("the renewed certificate and CA")
                    .isTrue();
            assertThat(tacacs(harbourTls, harbour.client("venue-1"), harbour))
                    .as("not the old ones")
                    .isFalse();
        }
    }

    /** A virtual server's TACACS+ over TLS with only its own certificate: default has plain TACACS+ only. */
    @Test
    void aVirtualServersOwnTacacsCertificateNeedsNoneOfDefaults() throws Exception {
        Map<String, String> settings = new HashMap<>(Map.of(
                "tacacs.enabled", "true",
                "tacacs.plain.port", "0",
                "tacacs.auth.timeout", "500ms",
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", "radius-secret",
                "nas.local.tacacs.key", "local-key"));
        settings.putAll(Map.of(
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.tacacs.tls.port", "0",
                "nas.venue.tacacs", "true",
                "nas.venue.tacacs.identity", "venue-1",
                "nas.venue.virtual-server", "harbour"));
        settings.putAll(ownTls("tacacs.tls."));
        Config config = Config.of(settings);
        ServerConfig server = UdpAgentTest.config(
                Duration.ZERO, 1024, dir.resolve("aeron-own-only").toString());
        try (RadiusServer radius = RadiusServer.builder(server, NasRegistry.from(config))
                .tacacs(TacacsConfig.from(config, "127.0.0.1"))
                .virtualServers(VirtualServers.from(config, "127.0.0.1", server.listenPort(), -1))
                .start()) {
            assertThat(tacacs(radius.streamPort("harbour", "tacacs-tls"), harbour.client("venue-1"), harbour))
                    .as("harbour's own certificate, no tacacs.tls.* of default's")
                    .isTrue();

            // without its own any more, its TLS listener would have no certificate: refused, nothing changes
            Map<String, String> dropped = new HashMap<>(settings);
            dropped.keySet()
                    .removeIf(k -> k.startsWith("virtual-server.harbour.tacacs.tls.")
                            && !k.equals("virtual-server.harbour.tacacs.tls.port"));
            dropped.put("tacacs.tls.ca", harbour.caPem.toString()); // default's in the file, not in use: no device
            assertThat(org.assertj.core.api.Assertions.catchThrowable(() -> radius.reload(Config.of(dropped))))
                    .hasMessageContaining("virtual-server.harbour.tacacs.tls.port: needs a certificate");
            assertThat(tacacs(radius.streamPort("harbour", "tacacs-tls"), harbour.client("venue-1"), harbour))
                    .as("still its own")
                    .isTrue();
        }
    }

    /** The answer's code to one Access-Request over RadSec from {@code client}, trusting {@code trusted}'s CA. */
    private static int radsec(int port, TestPki.Issued client, TestPki trusted) throws Exception {
        return Logins.radsec(port, TestPki.clientContext(client, trusted.ca, "TLSv1.3"), "nemo", "arctangent");
    }

    /** The same over DTLS; -1 when the association is not made or nothing answers. */
    private static int dtls(int port, TestPki.Issued client, TestPki trusted) {
        try (DtlsClient c = new DtlsClient(port, TestPki.clientContext(client, trusted.ca, "DTLS"))) {
            c.send(AuthAgentTest.accessRequest(1, "nemo", "arctangent", DtlsIT.DTLS));
            byte[] answer = c.receive(1_500);
            return answer == null ? -1 : answer[0] & 0xFF;
        } catch (Exception e) {
            return -1; // the handshake failed
        }
    }

    /** Whether a TACACS+ accounting record over TLS gets a reply that reads (ERROR here: no cluster). */
    private static boolean tacacs(int port, TestPki.Issued client, TestPki trusted) {
        try (TacacsTestClient device =
                TacacsTestClient.tls(port, TestPki.clientContext(client, trusted.ca, "TLSv1.3"))) {
            device.send(device.acctRequest(0x71, 0, "task_id=1"));
            return device.receive() != null;
        } catch (Exception e) {
            return false; // the handshake failed, or the connection was closed after it
        }
    }

    private static int harbourIndex(RadiusServer radius) {
        return radius.virtualServers().named("harbour").index();
    }
}

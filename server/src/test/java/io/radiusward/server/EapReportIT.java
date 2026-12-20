/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.radiusward.common.config.Config;
import io.radiusward.testing.TestPki;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * What a virtual server reports of its EAP (/virtual-servers): besides the methods and certificate, what PEAP and TTLS
 * offer inside their tunnel and the TLS versions, as it runs them.
 */
@Epic("RADIUS server")
@Feature("Authentication")
class EapReportIT {

    @TempDir
    Path dir;

    @Test
    void theTunnelsInnerMethodsAndTheTlsVersionsAreReported() throws Exception {
        TestPki pki = new TestPki(dir, "report");
        Path users = Files.writeString(dir.resolve("users"), "nemo    Cleartext-Password := \"arctangent\"\n");
        Map<String, String> settings = new HashMap<>(Map.ofEntries(
                Map.entry("server.id", "1"),
                Map.entry("server.listen.host", "127.0.0.1"),
                Map.entry("server.listen.port", "0"),
                Map.entry("server.aeron.dir", dir.resolve("aeron").toString()),
                Map.entry("cluster.members", "localhost"),
                Map.entry("cluster.base.port", Integer.toString(io.radiusward.testing.Ports.freePortBase(1))),
                Map.entry("server.auth.enabled", "true"),
                Map.entry("server.auth.port", "0"),
                Map.entry("auth.stores", "local"),
                Map.entry("auth.store.local.type", "file"),
                Map.entry("auth.store.local.path", users.toString()),
                Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                Map.entry("auth.eap.methods", "tls, peap, ttls"),
                Map.entry("auth.eap.tls.certificate", pki.serverPem.toString()),
                Map.entry("auth.eap.tls.key", pki.serverKey.toString()),
                Map.entry("auth.eap.tls.ca", pki.caPem.toString()),
                Map.entry("auth.eap.tls.versions", "TLSv1.3"),
                Map.entry("auth.eap.peap.inner", "mschapv2, gtc"),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "local-secret")));
        Config config = Config.of(settings);
        try (RadiusServer radius = RadiusServer.fromConfig(config, NasRegistry.from(config), AuthPlugins.NONE)) {
            RadiusServer.Authentication.Eap eap = radius.authentication(0).eap();
            assertThat(eap.methods()).containsExactly("tls", "peap", "ttls");
            assertThat(eap.peapInner()).as("as set").containsExactly("mschapv2", "gtc");
            assertThat(eap.ttlsInner()).as("the default").containsExactly("mschapv2", "gtc", "md5");
            assertThat(eap.tlsVersions()).containsExactly("TLSv1.3");
        }
    }
}

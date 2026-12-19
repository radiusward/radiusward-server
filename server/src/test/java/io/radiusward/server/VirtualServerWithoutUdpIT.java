/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.TestPki;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * A virtual server without RADIUS over UDP (ADR 0074): one with only RadSec opens no UDP socket, its devices log in
 * over RadSec, and a reload gives it UDP ports and takes them away again.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
class VirtualServerWithoutUdpIT {

    @TempDir
    static Path dir;

    static TestPki pki;

    @BeforeAll
    static void certificates() throws Exception {
        pki = new TestPki(dir, "no-udp");
    }

    private static int radsec(int port, String cn) throws Exception {
        return Logins.radsec(port, TestPki.clientContext(pki.client(cn), pki.ca, "TLSv1.3"), "nemo", "arctangent");
    }

    @Test
    void aVirtualServerWithOnlyRadsecHasNoUdpAndAReloadGivesAndTakesIt() throws Exception {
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
                Map.entry("auth.reject.delay", "0s"),
                Map.entry("radsec.enabled", "true"),
                Map.entry("radsec.port", "0"),
                Map.entry("radsec.certificate", pki.serverPem.toString()),
                Map.entry("radsec.key", pki.serverKey.toString()),
                Map.entry("radsec.ca", pki.caPem.toString()),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII)),
                Map.entry("virtual-server.lab.radsec.port", "0"),
                Map.entry("nas.lab-ap.radsec", "true"),
                Map.entry("nas.lab-ap.radsec.identity", "lab-ap-1"),
                Map.entry("nas.lab-ap.virtual-server", "lab")));
        Config start = Config.of(settings);
        ServerMain.check(start);
        try (RadiusServer radius = RadiusServer.fromConfig(start, NasRegistry.from(start), AuthPlugins.NONE)) {
            int labRadsec = radius.streamPort("lab", "radsec");
            assertThat(labRadsec).isPositive();
            assertThat(radius.accountingPort("lab")).as("no UDP socket").isEqualTo(-1);
            assertThat(radius.authPort("lab")).isEqualTo(-1);
            assertThat(radsec(labRadsec, "lab-ap-1"))
                    .as("its device over RadSec")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            String state = radius.stateJson();
            String lab = state.substring(state.indexOf("\"lab\":{"));
            assertThat(lab.substring(0, lab.indexOf("\"radsec\"")))
                    .as("/state: no UDP ports of lab's")
                    .doesNotContain("\"accounting\"")
                    .doesNotContain("\"auth\"");

            settings.put("virtual-server.lab.accounting.port", "0");
            settings.put("virtual-server.lab.auth.port", "0");
            radius.reload(Config.of(settings));
            io.radiusward.testing.Await.until(
                    java.time.Duration.ofSeconds(10),
                    "lab's UDP sockets opened by the agents, after the reload",
                    () -> radius.accountingPort("lab") > 0 && radius.authPort("lab") > 0);

            settings.remove("virtual-server.lab.accounting.port");
            settings.remove("virtual-server.lab.auth.port");
            radius.reload(Config.of(settings));
            io.radiusward.testing.Await.until(
                    java.time.Duration.ofSeconds(10),
                    "lab's UDP sockets closed",
                    () -> radius.accountingPort("lab") == -1 && radius.authPort("lab") == -1);
            assertThat(radsec(labRadsec, "lab-ap-1")).as("RadSec unchanged").isEqualTo(RadiusCode.ACCESS_ACCEPT);
        }
    }
}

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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code nas.<name>.udp = false}: the entry answers over RADIUS over TCP, its other transport, and a request from its
 * address over UDP gets the silence of an unknown address, though the same secret signs it.
 */
@Epic("RADIUS server")
@Feature("NAS clients")
class NasEntriesWithoutUdpIT {

    @TempDir
    Path dir;

    @Test
    void anEntryOffUdpIsAnsweredOverTcpOnlyAndAReloadPutsItBack() throws Exception {
        Path users = Files.writeString(dir.resolve("users"), "nemo    Cleartext-Password := \"arctangent\"\n");
        byte[] secret = AuthAgentTest.SECRET;
        Map<String, String> settings = new java.util.HashMap<>(Map.ofEntries(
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
                Map.entry("radius.tcp.enabled", "true"),
                Map.entry("radius.tcp.auth.port", "0"),
                Map.entry("radius.tcp.acct.port", "0"),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", new String(secret, StandardCharsets.US_ASCII)),
                Map.entry("nas.local.tcp", "true"),
                Map.entry("nas.local.udp", "false")));
        Config start = Config.of(settings);
        ServerMain.check(start);
        try (RadiusServer radius = RadiusServer.fromConfig(start, NasRegistry.from(start), AuthPlugins.NONE)) {
            int udp = radius.authPort("default");
            assertThat(Logins.tcp(radius.tcpPort(true), secret, "nemo", "arctangent"))
                    .as("over TCP: answered")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(Logins.pap(udp, secret, "nemo", "arctangent"))
                    .as("over UDP: as an unknown address, silence")
                    .isEqualTo(-1);

            settings.remove("nas.local.udp");
            radius.reload(Config.of(settings));
            assertThat(Logins.pap(udp, secret, "nemo", "arctangent"))
                    .as("UDP on again by a reload")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
        }
    }
}

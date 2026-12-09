/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import io.radiusward.testing.Await;
import io.radiusward.testing.Ports;
import io.radiusward.testing.TestPki;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The RADIUS server's own {@code /metrics} families, names and labels, as dashboards and alert rules know them: a
 * server with authentication, RadSec, DTLS, RADIUS over TCP and a proxy with two home servers, its {@code radiusward_server_*} lines with the values
 * left out, compared with {@code metrics-golden.txt}. A change to them is a change to what operators see; with
 * {@code -Dmetrics.update=true} the file is written anew, to be reviewed.
 */
class MetricsGoldenTest {

    private static final Path GOLDEN = Path.of("src/test/resources/metrics-golden.txt");

    @TempDir
    Path dir;

    @Test
    void theServersMetricFamiliesStayAsOperatorsKnowThem() throws Exception {
        TestPki pki = new TestPki(dir, "metrics");
        Path users = Files.writeString(dir.resolve("users"), "alice Cleartext-Password := \"secret\"\n");
        Map<String, String> settings = Map.ofEntries(
                Map.entry("server.id", "1"),
                Map.entry("server.listen.host", "127.0.0.1"),
                Map.entry("server.listen.port", "0"),
                Map.entry("server.aeron.dir", dir.resolve("aeron").toString()),
                Map.entry("cluster.members", "localhost"),
                Map.entry("cluster.base.port", Integer.toString(Ports.freePortBase(1))),
                Map.entry("server.auth.enabled", "true"),
                Map.entry("server.auth.port", "0"),
                Map.entry("auth.stores", "local"),
                Map.entry("auth.store.local.type", "file"),
                Map.entry("auth.store.local.path", users.toString()),
                Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                Map.entry("radsec.enabled", "true"),
                Map.entry("radsec.port", "0"),
                Map.entry("radsec.certificate", pki.serverPem.toString()),
                Map.entry("radsec.key", pki.serverKey.toString()),
                Map.entry("radsec.ca", pki.caPem.toString()),
                Map.entry("radsec.dtls.enabled", "true"),
                Map.entry("radsec.dtls.port", "0"),
                Map.entry("radius.tcp.enabled", "true"),
                Map.entry("radius.tcp.auth.port", "0"),
                Map.entry("radius.tcp.acct.port", "0"),
                Map.entry("proxy.enabled", "true"),
                Map.entry("home.a.address", "127.0.0.1:" + Ports.freePort()),
                Map.entry("home.a.secret", "secret-a"),
                Map.entry("home.b.address", "127.0.0.1:" + Ports.freePort()),
                Map.entry("home.b.secret", "secret-b"),
                Map.entry("pool.partner.servers", "a, b"),
                Map.entry("realm.partner.name", "partner.example"),
                Map.entry("realm.partner.pool", "partner"),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "testing123"),
                Map.entry("nas.local.tcp", "true"),
                Map.entry("nas.local.radsec", "true"),
                Map.entry("nas.local.dtls", "true"));
        Config config = Config.of(settings);
        List<String> lines;
        try (RadiusServer server = RadiusServer.fromConfig(config, NasRegistry.from(config), AuthPlugins.NONE)) {
            // the agents start on threads of their own; plain TCP is listed once its sockets are open
            Await.until(
                    Duration.ofSeconds(10),
                    "every transport listening",
                    () -> server.metrics().contains("radiusward_server_tcp_total"));
            lines = server.metrics()
                    .lines()
                    .filter(l -> l.contains("radiusward_server_"))
                    .map(l -> l.startsWith("#") ? l : l.substring(0, l.lastIndexOf(' '))) // the value left out
                    .toList();
        }
        String text = String.join("\n", lines) + "\n";
        if (Boolean.getBoolean("metrics.update")) {
            Files.writeString(GOLDEN, text, StandardCharsets.UTF_8);
        }
        assertThat(text).isEqualTo(Files.readString(GOLDEN, StandardCharsets.UTF_8));
    }
}

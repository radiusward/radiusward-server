/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import io.radiusward.testing.Ports;
import io.radiusward.testing.ShippedConfig;
import io.radiusward.testing.TestPki;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The RADIUS server configurations radiusward ships, the Compose stack's with its variants and the local cluster's,
 * read as the server reads them and started: each is parsed exactly as written, then a server starts from it with only
 * its ports, addresses and directories moved to this machine, and stops. A setting the strict readers refuse, or a
 * combination the server does not start with, fails here instead of in a user's first {@code docker compose up}.
 */
class ShippedServerConfigTest {

    @TempDir
    Path dir;

    /** The Compose configuration in a directory of the test's, with what its mounts and variants need. */
    private Path compose() throws Exception {
        Path etc = ShippedConfig.copy("deploy/compose/config", dir.resolve("etc"));
        for (String use : List.of("radsec", "eap")) { // certificates Compose mounts from a directory of the user's
            TestPki pki = new TestPki(dir, use);
            Path d = Files.createDirectories(etc.resolve(use));
            Files.copy(pki.serverPem, d.resolve("server.pem"));
            Files.copy(pki.serverKey, d.resolve("server.key"));
            Files.copy(pki.caPem, d.resolve("ca.pem"));
        }
        return etc;
    }

    /** Parses the files as written, then starts a server from them with only its ports and addresses moved here. */
    private void starts(List<Path> files, Map<String, String> env) throws Exception {
        starts(files, env, started -> {});
    }

    private void starts(List<Path> files, Map<String, String> env, java.util.function.Consumer<RadiusServer> check)
            throws Exception {
        Config shipped = Config.load(files, env);
        ServerConfig server = ServerConfig.from(shipped);
        AuthConfig.from(shipped);
        NasRegistry.from(shipped);
        RadsecConfig.from(shipped, server.listenHost());
        CoaConfig.from(shipped);
        ProxyConfig.from(shipped);
        RadiusServer.rejectDelay(shipped);
        TacacsConfig.from(shipped, server.listenHost());

        Map<String, String> here = new HashMap<>(env);
        here.put("RADIUSWARD_SERVER_LISTEN_HOST", "127.0.0.1");
        here.put("RADIUSWARD_SERVER_EGRESS_HOST", "127.0.0.1");
        here.put("RADIUSWARD_CLUSTER_MEMBERS", "localhost,localhost,localhost");
        here.put("RADIUSWARD_CLUSTER_BASE_PORT", Integer.toString(Ports.freePortBase(3)));
        here.put(
                "RADIUSWARD_SERVER_AERON_DIR",
                dir.resolve("aeron-" + System.nanoTime()).toString());
        for (String port : List.of(
                "SERVER_LISTEN_PORT",
                "SERVER_AUTH_PORT",
                "RADSEC_PORT",
                "RADSEC_DTLS_PORT",
                "RADIUS_TCP_AUTH_PORT",
                "RADIUS_TCP_ACCT_PORT",
                "PROXY_COA_PORT",
                "TACACS_TLS_PORT",
                "TACACS_PLAIN_PORT")) {
            here.put("RADIUSWARD_" + port, "0");
        }
        Config local = Config.load(files, here);
        try (RadiusServer started = RadiusServer.fromConfig(local, NasRegistry.from(local), AuthPlugins.NONE)) {
            assertThat(started.config().serverId()).isEqualTo(server.serverId());
            check.accept(started);
        }
    }

    @Test
    void theComposeServersStart() throws Exception {
        Path etc = compose();
        List<Path> files = List.of(etc.resolve("server.properties"), etc.resolve("nas-clients.properties"));
        starts(files, ShippedConfig.composeEnv(etc, "compose.yaml"));
        for (String profile : List.of("compose.standard.yaml", "compose.large.yaml")) {
            starts(files, ShippedConfig.composeEnv(etc, "compose.yaml", profile));
        }
    }

    @Test
    void theComposeServersStartWithRadsecDtlsAndTcp() throws Exception {
        Path etc = compose();
        starts(
                List.of(
                        etc.resolve("server.properties"),
                        etc.resolve("nas-clients.properties"),
                        etc.resolve("radsec.properties")),
                ShippedConfig.composeEnv(etc, "compose.yaml", "compose.radsec.yaml"),
                started -> {
                    assertThat(started.radsecPort()).as("RadSec listening").isPositive();
                    assertThat(started.dtlsPort()).as("DTLS listening").isPositive();
                });
    }

    @Test
    void theComposeServersStartWithTacacs() throws Exception {
        Path etc = compose();
        Map<String, String> env = ShippedConfig.composeEnv(etc, "compose.yaml", "compose.tacacs.yaml");
        assertThat(env.get("TACACS_KEY")).as("the overlay's default key").isEqualTo("tac_plus_key");
        starts(
                List.of(
                        etc.resolve("server.properties"),
                        etc.resolve("nas-clients.properties"),
                        etc.resolve("tacacs.properties")),
                env,
                started -> {
                    assertThat(started.tacacsPort(false))
                            .as("plain TACACS+ listening")
                            .isPositive();
                    assertThat(started.tacacsPort(true))
                            .as("no device uses TLS in the overlay")
                            .isEqualTo(-1);
                });
    }

    @Test
    void theComposeServersStartWithEap() throws Exception {
        Path etc = compose();
        Map<String, String> env = ShippedConfig.composeEnv(etc, "compose.yaml", "compose.eap.yaml");
        assertThat(env.get("RADIUSWARD_AUTH_EAP_METHODS")).isEqualTo("peap, ttls, tls, teap");
        assertThat(EapConfig.from(Config.load(List.of(etc.resolve("server.properties")), env))
                        .methods())
                .as("the EAP methods the variant turns on")
                .contains("peap", "ttls", "tls", "teap");
        starts(List.of(etc.resolve("server.properties"), etc.resolve("nas-clients.properties")), env);
    }

    @Test
    void theLocalServersStart() throws Exception {
        Path local = ShippedConfig.copy("config/local", dir.resolve("local"));
        for (String server : List.of("server-a", "server-b")) {
            starts(List.of(local.resolve(server + ".properties"), local.resolve("nas-clients.properties")), Map.of());
        }
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.testing.Await;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import org.junit.jupiter.api.Test;

/**
 * SIGHUP reloads a RADIUS server's configuration files (ADR 0054): a NAS entry first on another address does not get its
 * requests answered; after its file names the right address and the RADIUS server gets SIGHUP, it does — the process keeps
 * running, its other settings unchanged.
 */
@Epic("Operations")
@Feature("Configuration reload")
@Link(
        name = "ADR 0054",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0054-config-reload.md")
class ConfigReloadIT extends E2eTestBase {

    @Override
    void configure(ProcessCluster cluster) throws Exception {
        cluster.nasConfig("nas.local.address=192.0.2.1"); // overrides the loopback entry: no NAS for 127.0.0.1
    }

    @Test
    void hangUpReloadsTheNasEntries() throws Exception {
        int port = cluster.radiusPort("server-a");
        assertThat(nas.exchange(port, Nas.request(1, 1, "reload-1", 0), 2, Duration.ofMillis(500)))
                .as("unknown NAS")
                .isNull();
        cluster.nasConfig("");
        assertThat(Files.readString(dir.resolve("nas-clients.properties"))).doesNotContain("192.0.2.1");
        cluster.hangUp("server-a");
        nas.ack(port, Nas.request(2, 1, "reload-1", 0));
        assertThat(cluster.running("server-a")).isTrue();
        Await.until(
                Duration.ofSeconds(10),
                "configuration reloaded in server-a.log",
                () -> read(dir.resolve("server-a.log"))
                        .contains("configuration reloaded")); // the log is written asynchronously
        assertThat(Files.readString(dir.resolve("server-a.log"))).contains("configuration reloaded");
    }

    /** The log's text so far, empty before it exists. */
    private static String read(Path log) {
        try {
            return Files.exists(log) ? Files.readString(log) : "";
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }
}

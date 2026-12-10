/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.testing.TestPki;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;

/**
 * A RADIUS server with TACACS+ for tests outside this module (radclient's): one user from a users file, the device
 * 127.0.0.1 over TLS (the server's certificate and CA of {@code pki}) and plain TACACS+ with {@code key}, no cluster.
 */
public final class TacacsTestServer {

    private TacacsTestServer() {}

    /** Starts the server; its ports are {@link RadiusServer#tacacsPort(boolean)}. */
    public static RadiusServer start(Path dir, TestPki pki, String user, String password, String key) throws Exception {
        Path users = Files.writeString(dir.resolve("users"), user + " Cleartext-Password := \"" + password + "\"\n");
        Config settings = Config.of(Map.ofEntries(
                Map.entry("auth.stores", "local"),
                Map.entry("auth.store.local.type", "file"),
                Map.entry("auth.store.local.path", users.toString()),
                Map.entry("auth.store.local.chap", "true"),
                Map.entry("auth.store.local.mschap", "true"),
                Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                Map.entry("tacacs.enabled", "true"),
                Map.entry("tacacs.tls.port", "0"),
                Map.entry("tacacs.plain.port", "0"),
                Map.entry("tacacs.tls.certificate", pki.serverPem.toString()),
                Map.entry("tacacs.tls.key", pki.serverKey.toString()),
                Map.entry("tacacs.tls.ca", pki.caPem.toString()),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "radius-secret"),
                Map.entry("nas.local.tacacs", "true"),
                Map.entry("nas.local.tacacs.key", key),
                Map.entry("tacacs.auth.timeout", "1s"))); // no cluster: accounting answered with ERROR after it
        AuthConfig auth = new AuthConfig(true, 0, 2, 256, 4096, Duration.ofSeconds(10));
        return RadiusServer.builder(
                        UdpAgentTest.config(
                                Duration.ZERO, 1024, dir.resolve("aeron-tacacs").toString()),
                        NasRegistry.from(settings))
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(settings, auth))
                .tacacs(TacacsConfig.from(settings, "127.0.0.1"))
                .start();
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.testing.TestPki;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;

/**
 * A RADIUS server with the TLS-based EAP methods for tests outside this module (the load generator's): users from a
 * file, the server's certificate and CA of {@code pki}, NAS 127.0.0.1 with secret {@code testing123}, no cluster.
 */
public final class EapTestServer {

    public static final byte[] SECRET = UdpAgentTest.SECRET;

    private EapTestServer() {}

    /**
     * Starts a server offering EAP-TLS, PEAP, TTLS and TEAP (inner Basic-Password-Auth), with user {@code user} and
     * password {@code password}; EAP-TLS takes any client certificate of the CA, its name as the user.
     */
    public static RadiusServer start(Path dir, TestPki pki, String user, String password) throws Exception {
        Path users = Files.writeString(dir.resolve("users"), user + " Cleartext-Password := \"" + password + "\"\n");
        Config settings = Config.of(Map.ofEntries(
                Map.entry("auth.stores", "local"),
                Map.entry("auth.store.local.type", "file"),
                Map.entry("auth.store.local.path", users.toString()),
                Map.entry("auth.store.local.mschap", "true"),
                Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                Map.entry("auth.eap.methods", "peap, ttls, tls, teap"),
                Map.entry("auth.eap.teap.inner", "basic, mschapv2, gtc"),
                Map.entry("auth.eap.tls.certificate", pki.serverPem.toString()),
                Map.entry("auth.eap.tls.key", pki.serverKey.toString()),
                Map.entry("auth.eap.tls.ca", pki.caPem.toString()),
                Map.entry("auth.eap.tls.identity", "certificate"),
                Map.entry("auth.reject.delay", "0s")));
        AuthConfig auth = new AuthConfig(true, 0, 4, 256, 4096, Duration.ofSeconds(10));
        ServerConfig c = UdpAgentTest.config(Duration.ZERO, 1024);
        ServerConfig config = new ServerConfig(
                c.serverId(),
                c.listenHost(),
                0,
                c.socketReceiveBuffer(),
                c.clusterMembers(),
                c.clusterBasePort(),
                c.egressHost(),
                c.profile(),
                c.pendingCapacity(),
                c.pendingTimeout(),
                c.resubmitAfter(),
                c.responseCacheTtl(),
                c.dedicatedThreads(),
                c.idleStrategy(),
                new File(dir.toFile(), "aeron").getPath(),
                c.dictionaryDir(),
                c.debugResponseDelay());
        return RadiusServer.builder(config, AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.REQUIRED))
                .auth(auth)
                .handlerFactory(RadiusServer.storeHandler(settings, auth))
                .start();
    }
}

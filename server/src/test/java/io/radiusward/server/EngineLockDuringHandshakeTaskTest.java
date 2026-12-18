/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.testing.TestPki;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Why a connection whose handshake tasks run is closed without touching its engine ({@link StreamPeer#shut}): the
 * JDK's engine runs a delegated task under the engine's lock, and {@code closeOutbound} takes the same lock. A
 * certificate check that waits (for an OCSP answer, say) would make the caller, the agent's thread, wait with it.
 */
class EngineLockDuringHandshakeTaskTest {

    @TempDir
    Path dir;

    private final CountDownLatch checking = new CountDownLatch(1);
    private final CountDownLatch answered = new CountDownLatch(1);

    /** A trust manager whose check of the client's certificate waits, as one asking an OCSP responder does. */
    private final X509ExtendedTrustManager waiting = new X509ExtendedTrustManager() {
        private void hold() {
            checking.countDown();
            try {
                answered.await(30, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {
            hold();
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) {
            hold();
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
            hold();
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) {}

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {}

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }
    };

    @Test
    void closingAnEngineWaitsForItsRunningHandshakeTask() throws Exception {
        TestPki pki = new TestPki(dir, "lock");
        KeyStore keys = KeyStore.getInstance("PKCS12");
        keys.load(null, null);
        keys.setKeyEntry("server", pki.server.keys().getPrivate(), new char[0], new Certificate[] {
            pki.server.certificate(), pki.ca.certificate()
        });
        KeyManagerFactory keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keyManagers.init(keys, new char[0]);
        SSLContext serverContext = SSLContext.getInstance("TLS");
        serverContext.init(keyManagers.getKeyManagers(), new TrustManager[] {waiting}, null);
        SSLEngine server = serverContext.createSSLEngine();
        server.setUseClientMode(false);
        server.setNeedClientAuth(true);
        SSLEngine client = TestPki.clientContext(pki.client("router"), pki.ca).createSSLEngine("radius.test", 2083);
        client.setUseClientMode(true);

        Thread handshake = Thread.ofPlatform().daemon().start(() -> {
            try {
                handshakeUntilTheServerChecksTheClient(client, server);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        assertThat(checking.await(20, TimeUnit.SECONDS))
                .as("the server's task is checking the client's certificate")
                .isTrue();

        Thread closing = Thread.ofPlatform().daemon().start(server::closeOutbound);
        closing.join(500);
        assertThat(closing.isAlive())
                .as("closeOutbound waits for the engine's lock, which the task holds while it checks")
                .isTrue();

        answered.countDown(); // the OCSP answer arrives
        closing.join(10_000);
        assertThat(closing.isAlive()).as("only then does the close go through").isFalse();
        handshake.join(10_000);
    }

    /** Drives both engines in memory; returns once the server's delegated tasks have run (the last one waits). */
    private static void handshakeUntilTheServerChecksTheClient(SSLEngine client, SSLEngine server) throws Exception {
        ByteBuffer toServer = ByteBuffer.allocate(1 << 17);
        ByteBuffer toClient = ByteBuffer.allocate(1 << 17);
        ByteBuffer app = ByteBuffer.allocate(1 << 17);
        ByteBuffer empty = ByteBuffer.allocate(0);
        client.beginHandshake();
        server.beginHandshake();
        for (int round = 0; round < 100; round++) {
            for (int i = 0; i < 20 && client.getHandshakeStatus() != HandshakeStatus.NOT_HANDSHAKING; i++) {
                HandshakeStatus status = client.getHandshakeStatus();
                if (status == HandshakeStatus.NEED_TASK) {
                    Runnable task;
                    while ((task = client.getDelegatedTask()) != null) {
                        task.run();
                    }
                } else if (status == HandshakeStatus.NEED_WRAP) {
                    client.wrap(empty, toServer);
                } else {
                    toClient.flip();
                    boolean nothing = !toClient.hasRemaining();
                    if (!nothing) {
                        client.unwrap(toClient, app);
                        app.clear();
                    }
                    toClient.compact();
                    if (nothing) {
                        break;
                    }
                }
            }
            for (int i = 0; i < 20 && server.getHandshakeStatus() != HandshakeStatus.NOT_HANDSHAKING; i++) {
                HandshakeStatus status = server.getHandshakeStatus();
                if (status == HandshakeStatus.NEED_TASK) {
                    Runnable task;
                    while ((task = server.getDelegatedTask()) != null) {
                        task.run(); // the certificate check waits in here
                    }
                } else if (status == HandshakeStatus.NEED_WRAP) {
                    server.wrap(empty, toClient);
                } else {
                    toServer.flip();
                    boolean nothing = !toServer.hasRemaining();
                    if (!nothing) {
                        server.unwrap(toServer, app);
                        app.clear();
                    }
                    toServer.compact();
                    if (nothing) {
                        break;
                    }
                }
            }
            if (server.isOutboundDone()) {
                return; // closed by the test while its task waited
            }
        }
    }
}

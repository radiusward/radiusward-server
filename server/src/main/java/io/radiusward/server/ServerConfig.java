/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.Profile;
import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

/** RADIUS server settings (see {@code docs/configuration.md}). */
public record ServerConfig(
        int serverId,
        String listenHost,
        int listenPort,
        int socketReceiveBuffer,
        List<String> clusterMembers,
        int clusterBasePort,
        String egressHost,
        Profile profile,
        int pendingCapacity,
        Duration pendingTimeout,
        Duration resubmitAfter,
        Duration responseCacheTtl,
        int responseCacheEntries,
        boolean dedicatedThreads,
        String idleStrategy,
        String aeronDir,
        Path dictionaryDir,
        Duration debugResponseDelay,
        Duration answerTimeout) {

    /** With the profile's response cache and the default answer timeout ({@code server.cluster.answer.timeout}). */
    public ServerConfig(
            int serverId,
            String listenHost,
            int listenPort,
            int socketReceiveBuffer,
            List<String> clusterMembers,
            int clusterBasePort,
            String egressHost,
            Profile profile,
            int pendingCapacity,
            Duration pendingTimeout,
            Duration resubmitAfter,
            Duration responseCacheTtl,
            boolean dedicatedThreads,
            String idleStrategy,
            String aeronDir,
            Path dictionaryDir,
            Duration debugResponseDelay) {
        this(
                serverId,
                listenHost,
                listenPort,
                socketReceiveBuffer,
                clusterMembers,
                clusterBasePort,
                egressHost,
                profile,
                pendingCapacity,
                pendingTimeout,
                resubmitAfter,
                responseCacheTtl,
                profile.cachedResponses(),
                dedicatedThreads,
                idleStrategy,
                aeronDir,
                dictionaryDir,
                debugResponseDelay,
                ClusterClientAgent.ANSWER_TIMEOUT);
    }

    public static ServerConfig from(Config config) {
        Profile profile = config.enumValue("profile", Profile.class, Profile.SMALL);
        int id = config.integer("server.id", 1);
        boolean debug = config.bool("debug.enabled", false);
        Duration delay = config.duration("debug.response.delay", Duration.ZERO);
        if (!delay.isZero() && !debug) {
            throw new ConfigException(
                    "debug.response.delay: only allowed with debug.enabled=true (never in production)");
        }
        String threading = config.choice(
                "server.threading", profile == Profile.LARGE ? "dedicated" : "shared", "shared", "dedicated");
        String idle = config.choice(
                "server.idle.strategy", profile.idleStrategyName(), Profile.IDLE_STRATEGIES.toArray(String[]::new));
        Path dictionaryDir = Path.of(config.string("dictionary.dir", "/etc/radiusward/dictionary.d"));
        return new ServerConfig(
                id,
                config.string("server.listen.host", "0.0.0.0"),
                config.port("server.listen.port", 1813),
                (int) config.bytes("server.socket.receive.buffer", 4L << 20),
                config.list("cluster.members", List.of("localhost", "localhost", "localhost")),
                config.port("cluster.base.port", 9000),
                config.string("server.egress.host", "localhost"),
                profile,
                config.integer("server.pending.capacity", profile.pendingRequests()),
                config.duration("server.pending.timeout", Duration.ofSeconds(5)),
                config.duration("server.retransmit.resubmit.after", Duration.ofSeconds(1)),
                config.duration("server.response.cache.ttl", Duration.ofSeconds(30)),
                config.integer("server.response.cache.entries", profile.cachedResponses(), 1, 1 << 24),
                threading.equals("dedicated"),
                idle,
                config.string(
                        "server.aeron.dir",
                        new File(
                                        System.getProperty("java.io.tmpdir"),
                                        "radiusward-server-" + id + "-"
                                                + ProcessHandle.current().pid())
                                .getPath()),
                Files.isDirectory(dictionaryDir) ? dictionaryDir : null,
                delay,
                config.positive("server.cluster.answer.timeout", ClusterClientAgent.ANSWER_TIMEOUT));
    }
}

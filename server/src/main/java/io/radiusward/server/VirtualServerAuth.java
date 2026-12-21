/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import java.util.Set;

/**
 * A virtual server's authentication settings (ADR 0074, V2a): its own when it has any {@code
 * virtual-server.<name>.auth.*} key, then only those (the same names as {@code auth.*}); else {@code default}'s. Never
 * a mix of the two. The authentication log and the plug-in directory are the process's and stay shared.
 */
final class VirtualServerAuth {

    /** Process-wide keys under {@code auth.}: kept as they are in a virtual server's view. */
    /**
     * default's settings a virtual server's own authentication settings keep unless they set them: the log, the
     * plug-ins, and the pools' database ({@code ip_pool} is shared, ADR 0079), so its own pools need no URL of their own.
     */
    static final Set<String> SHARED = Set.of("auth.log.", "auth.plugins.dir", "auth.pool.sql.", "auth.pool.sessions");

    private VirtualServerAuth() {}

    /**
     * Whether virtual server {@code name} has authentication settings of its own: any {@code
     * virtual-server.<name>.auth.*} key but {@code auth.port}, which is its UDP port (V1), not a setting of {@code
     * auth.*}.
     */
    static boolean own(Config config, String name) {
        if (VirtualServers.DEFAULT.equals(name)) {
            return false;
        }
        for (String key : config.names("virtual-server." + name + ".auth")) {
            if (!key.equals("port")) {
                return true;
            }
        }
        return false;
    }

    /** The configuration virtual server {@code name} decides with: its own {@code auth.*}, or {@code config} itself. */
    static Config of(Config config, String name) {
        return own(config, name) ? config.scoped("virtual-server." + name + ".", "auth.", SHARED) : config;
    }
}

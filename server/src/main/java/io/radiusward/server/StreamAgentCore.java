/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.management.PrometheusWriter;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import org.agrona.concurrent.Agent;

/**
 * What the stream agents ({@link RadsecAgent}, {@link TacacsAgent}) share about their virtual servers (ADR 0074): the
 * listeners a reload opens, moves and closes, and the certificates of virtual servers with their own.
 */
abstract class StreamAgentCore implements Agent {

    /** The virtual servers' listeners; {@code default}'s are the agent's own. */
    final Listeners listeners = new Listeners();

    /** Set by the agent's constructor, replaced by a reload (S3); read once per accepted connection. */
    volatile VirtualServerTls certificates;

    /** {@code default}'s server certificate; {@code null} without one. */
    abstract TlsCredentials defaultCredentials();

    /**
     * What a reload to {@code raw} changes here, built now: its entries numbered against the ones in use and the
     * certificates of virtual servers with their own, loaded; either refuses the reload with a {@code ConfigException}.
     *
     * @param fresh the NAS entries the reload configures
     * @param next the virtual servers once it commits
     */
    abstract ReloadPart reloadPart(io.radiusward.common.config.Config raw, NasRegistry fresh, VirtualServers next);

    /** Closes a port a virtual server moved away from, with its connections; done when the agent next works. */
    final void closePort(int virtualServer, int port) {
        listeners.close(virtualServer, port);
    }

    /** The listeners of the virtual servers and their state, for {@code /state} and the API; any thread. */
    final List<Listeners.Port> ports() {
        return listeners.ports();
    }

    /** The credentials virtual server {@code index}'s TLS listeners use: its own, or default's. */
    final TlsCredentials credentialsOf(int index) {
        TlsCredentials own = certificates.credentials(index);
        return own != null ? own : defaultCredentials();
    }

    /** The certificates of virtual servers with their own, as a reload builds the next from. */
    final VirtualServerTls ownTls() {
        return certificates;
    }

    /**
     * A reload's certificates of virtual servers with their own (S3), before its listeners change: new connections
     * take them, open ones keep their sessions.
     */
    final void ownTls(VirtualServerTls next) {
        this.certificates = next;
    }

    /** The virtual servers with certificates of their own, by name. */
    final Map<String, TlsCredentials> ownCredentials() {
        return certificates.byName();
    }

    /** A certificate's reloads, loaded and failed, labelled with its {@code use}. */
    static void reloads(PrometheusWriter w, String radiusServer, String use, TlsCredentials c) {
        w.sample(c.reloads(), "server", radiusServer, "use", use, "result", "loaded");
        w.sample(c.reloadFailures(), "server", radiusServer, "use", use, "result", "failed");
    }

    static void quietly(java.io.Closeable c) {
        try {
            c.close();
        } catch (IOException e) {
            // closing anyway
        }
    }
}

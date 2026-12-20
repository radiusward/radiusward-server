/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.radius.dictionary.Dictionary;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.agrona.CloseHelper;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * A reload of the RADIUS server's configuration (ADR 0054, ADR 0074) in two steps. {@link #prepare} checks what only a
 * restart changes and builds everything new into a {@link Plan}: NAS entries, identity stores, policies, handlers of
 * new virtual servers, TACACS+ rules, reject delays. {@link Plan#commit} puts them in use. A plan closed without a
 * commit closes everything it built, so a reload that fails at any step leaves nothing behind and changes nothing.
 */
final class ServerReload {

    private static final Logger LOG = LogManager.getLogger(ServerReload.class);

    /** How long a store or handler being replaced stays open for requests already with the workers. */
    static final Duration STORE_GRACE = Duration.ofSeconds(30);

    private final VirtualServerDirectory directory;
    private final NasRegistry registry;
    private final AccessHandler handler; // default's
    private final VirtualServerHandlers handlers; // null without authentication
    private final AuthAgent authAgent; // null without authentication
    private final UdpAgent udpAgent;
    private final RadsecAgent radsecAgent; // null without RadSec
    private final TacacsAgent tacacsAgent; // null without TACACS+
    private final Dictionary dictionary;
    private final int workers;

    ServerReload(
            VirtualServerDirectory directory,
            NasRegistry registry,
            AccessHandler handler,
            VirtualServerHandlers handlers,
            AuthAgent authAgent,
            UdpAgent udpAgent,
            RadsecAgent radsecAgent,
            TacacsAgent tacacsAgent,
            Dictionary dictionary,
            int workers) {
        this.directory = directory;
        this.registry = registry;
        this.handler = handler;
        this.handlers = handlers;
        this.authAgent = authAgent;
        this.udpAgent = udpAgent;
        this.radsecAgent = radsecAgent;
        this.tacacsAgent = tacacsAgent;
        this.dictionary = dictionary;
        this.workers = workers;
    }

    /**
     * What a reload of {@code raw} refuses before it changes anything: virtual servers and ports that change with a
     * restart only. Nothing is built.
     *
     * @return the virtual servers {@code raw} defines, indexes kept
     */
    VirtualServers check(Config raw, VirtualServers current, RestartOnly restartOnly) {
        currentServers = current;
        VirtualServers.VirtualServer first = current.get(0);
        // ADR 0074, V5a: virtual servers come and go and move their ports with a reload; default's ports do not
        VirtualServers next = VirtualServers.from(raw, first.host(), first.accountingPort(), first.authPort(), current);
        if (restartOnly != null) { // what start read and a reload would only pretend to change
            List<String> kept = new ArrayList<>();
            for (VirtualServers.VirtualServer v : next.all()) {
                if (v.index() > 0 && current.byIndex(v.index()) != null) {
                    kept.add(v.name());
                }
            }
            restartOnly.check(raw, kept);
        }
        drainingPorts(next);
        for (VirtualServers.VirtualServer v : next.all()) {
            if (v.index() > 0
                    && v.port(PortKind.TACACS_TLS) >= 0
                    && !v.ownCertificate(VirtualServers.TACACS_TLS)
                    && (tacacsAgent == null || tacacsAgent.credentials() == null)) {
                throw new ConfigException("virtual-server." + v.name() + ".tacacs.tls.port: needs a certificate, its"
                        + " own (virtual-server." + v.name() + ".tacacs.tls.*) or default's, and default's is not in"
                        + " use (it comes with a restart); nothing was reloaded");
            }
            if (v.index() > 0 && current.byIndex(v.index()) == null && VirtualServerProxy.own(raw, v.name())) {
                throw new ConfigException("virtual-server." + v.name() + ".proxy: a new virtual server with proxy"
                        + " settings of its own starts with a restart; nothing was reloaded");
            }
        }
        return next;
    }

    /**
     * Builds and closes again each virtual server's own identity stores of {@code raw}, as a reload would build them:
     * one that does not open is refused, named by its virtual server's key.
     */
    void ownStoresOpen(Config raw, VirtualServers next) {
        if (!(handler instanceof StoreAccessHandler defaults)) {
            return; // no authentication here
        }
        for (VirtualServers.VirtualServer v : next.all()) {
            if (v.index() == 0 || !VirtualServerAuth.own(raw, v.name())) {
                continue;
            }
            try (AuthStores stores = AuthStores.from(
                    VirtualServerAuth.of(raw, v.name()),
                    workers,
                    dictionary,
                    defaults.stores().plugins())) {
                stores.order(); // opened: closed again at once
            } catch (ConfigException e) {
                String m = e.getMessage();
                throw new ConfigException(m.startsWith("auth.") ? "virtual-server." + v.name() + "." + m : m, e);
            }
        }
    }

    /**
     * Checks {@code raw} and builds everything it needs; nothing is in use until {@link Plan#commit}. Whatever was
     * built before a step that fails is closed again before the failure is thrown.
     */
    Plan prepare(Config raw, VirtualServers current, RestartOnly restartOnly) {
        Plan plan = new Plan(raw, current, check(raw, current, restartOnly));
        try {
            plan.build();
            return plan;
        } catch (RuntimeException e) {
            plan.close();
            throw e;
        }
    }

    /** A virtual server's own stores and policies, replacing those of its handler. */
    private record Own(StoreAccessHandler handler, AuthStores stores, AccessPolicies policies) {}

    /** Everything one reload built, put in use by {@link #commit} or closed by {@link #close}. */
    final class Plan implements AutoCloseable {

        private final Config raw;
        private final VirtualServers current;
        private final VirtualServers next;
        /** What this plan built and must close unless committed. */
        private final Rollback built = new Rollback();

        private NasRegistry fresh;
        private Duration delay;
        private Duration[] delays;
        private final List<Own> own = new ArrayList<>();
        private final StoreAccessHandler stores = handler instanceof StoreAccessHandler h ? h : null;
        private AuthStores nextStores;
        private AccessPolicies policies;
        private AccessHandler[] nextHandlers; // by index, a new virtual server's own built here (V5a)
        private final List<AccessHandler> retired = new ArrayList<>();
        private TacacsRulesFile tacacsRules;
        private TacacsRules nextTacacs;
        /** The stream agents' entries, devices and certificates (S3, S4, S4b). */
        private final List<ReloadPart> parts = new ArrayList<>();

        private Plan(Config raw, VirtualServers current, VirtualServers next) {
            this.raw = raw;
            this.current = current;
            this.next = next;
        }

        /** The virtual servers once committed. */
        VirtualServers next() {
            return next;
        }

        /** Registers {@code c} to be closed unless the plan is committed; returns it. */
        private <T extends AutoCloseable> T built(T c) {
            return built.add(c);
        }

        private void build() {
            fresh = NasRegistry.configured(raw, current);
            delay = RadiusServer.rejectDelay(raw);
            delays = new Duration[next.size()];
            for (VirtualServers.VirtualServer v : next.all()) {
                Config view = VirtualServerAuth.of(raw, v.name());
                delays[v.index()] = RadiusServer.rejectDelay(view);
                if (current.byIndex(v.index()) != null
                        && handlers != null
                        && handlers.forVirtualServer(v.index()) != handler
                        && VirtualServerAuth.own(raw, v.name()) // keeps settings of its own: reloaded in place
                        && handlers.forVirtualServer(v.index()) instanceof StoreAccessHandler h) {
                    AuthStores ownStores = built(AuthStores.from(
                            view, workers, dictionary, h.stores().plugins()));
                    own.add(new Own(h, ownStores, AccessPolicies.from(view, dictionary)));
                }
            }
            tacacsRules = tacacsAgent != null && tacacsAgent.authorizations() != null
                    ? tacacsAgent.authorizations().rules()
                    : null;
            nextTacacs = tacacsRules == null
                    ? null
                    : tacacsRules.read(name ->
                            fresh.clients().stream().anyMatch(n -> n.name().equals(name)));
            if (fresh.clients().isEmpty() && registry.dynamic() == null) {
                throw new ConfigException("no NAS configured: add nas.<name>.address and nas.<name>.secret");
            }
            if (stores != null) {
                nextStores = built(AuthStores.from(
                        raw, workers, dictionary, stores.stores().plugins()));
                policies = AccessPolicies.from(raw, dictionary);
            }
            if (handlers != null) {
                buildHandlers();
            }
            for (StreamAgentCore agent : java.util.Arrays.asList(radsecAgent, tacacsAgent)) {
                if (agent != null) { // a certificate that does not load fails the reload before anything changed
                    parts.add(agent.reloadPart(raw, fresh, next));
                }
            }
        }

        /**
         * The handlers by index: a removed virtual server's own retired, a new one's built from {@code raw}; one that
         * gets settings of its own gets its own handler, one that gives them up goes back to default's and its own is
         * retired (ADR 0074, V5f).
         */
        private void buildHandlers() {
            nextHandlers = new AccessHandler[next.size()];
            for (int i = 0; i < nextHandlers.length; i++) {
                AccessHandler was = i < handlers.size() ? handlers.forVirtualServer(i) : handler;
                if (i > 0
                        && was != handler
                        && (next.byIndex(i) == null
                                || !VirtualServerAuth.own(raw, next.byIndex(i).name()))) {
                    // a removed virtual server's own, or one it gives up: closed once the grace ends. A removed
                    // one's index keeps it, so requests already queued for the workers are decided with it (nothing
                    // new reaches that index); one that gives it up decides with default's from now on
                    retired.add(was);
                    nextHandlers[i] = next.byIndex(i) == null ? was : handler;
                    continue;
                }
                nextHandlers[i] = was;
            }
            for (VirtualServers.VirtualServer v : next.all()) {
                boolean added = v.index() > 0 && current.byIndex(v.index()) == null;
                boolean gains = v.index() > 0 && !added && nextHandlers[v.index()] == handler; // had default's
                if ((added || gains)
                        && handler instanceof StoreAccessHandler defaults
                        && VirtualServerAuth.own(raw, v.name())) {
                    Config view = VirtualServerAuth.of(raw, v.name());
                    AuthStores ownStores = built(AuthStores.from(
                            view, workers, dictionary, defaults.stores().plugins()));
                    StoreAccessHandler h = new StoreAccessHandler(ownStores, dictionary, System::currentTimeMillis);
                    built.replaceNewest(h); // ownStores: closed with its handler from now on, once
                    h.policies(AccessPolicies.from(view, dictionary));
                    h.proxyInner(defaults.innerProxy()); // default's realms: it has none of its own
                    nextHandlers[v.index()] = h;
                } else if (added) {
                    nextHandlers[v.index()] = handler;
                }
            }
        }

        /**
         * Puts everything built in use, tables by index before the registry can name a new index, sockets after it.
         *
         * @param tracer the traces' conditions, read again; {@code null} without traces
         * @param retireGrace how long a removed virtual server's own handler stays open for requests in flight
         * @return what was applied
         */
        String commit(Tracer tracer, Duration retireGrace) {
            built.keep(); // from here on, what was built belongs to what uses it
            int before = registry.clients().size();
            String changes = ReloadSummary.of(current, next, registry, fresh); // before the registry is replaced
            directory.publish(next); // the agent, the workers and CoA see the new virtual servers at once
            if (nextHandlers != null) {
                handlers.replace(nextHandlers);
            }
            registry.replace(fresh);
            parts.forEach(ReloadPart::tables); // after the registry: an index's entry and its address lookup agree
            if (authAgent != null) {
                authAgent.rejectDelay(delay);
                for (int i = 1; i < delays.length; i++) {
                    if (delays[i] != null) { // null: an index a reload removed
                        authAgent.rejectDelay(i, delays[i]);
                    }
                }
            }
            for (Own o : own) {
                o.handler().reload(o.stores(), STORE_GRACE);
                o.handler().policies(o.policies());
            }
            if (stores != null) {
                stores.reload(nextStores, STORE_GRACE);
                stores.policies(policies);
            }
            if (tracer != null) {
                tracer.reconfigure(raw);
            }
            if (tacacsRules != null) {
                tacacsRules.use(nextTacacs);
            }
            udpAgent.virtualServersChanged(next); // sockets opened, moved and closed when the agents next receive
            if (authAgent != null) {
                authAgent.virtualServersChanged(next);
            }
            parts.forEach(ReloadPart::sockets); // stream listeners the same way, certificates first
            retire(retired, retireGrace);
            String summary = "NAS entries: " + fresh.clients().size() + " (were " + before + ")"
                    + ", virtual servers: " + next.all().size() + " (were "
                    + current.all().size() + ")"
                    + (stores != null ? ", stores: " + String.join(", ", nextStores.order()) : "")
                    + (nextTacacs != null ? ", TACACS+ rules: " + nextTacacs.size() : "")
                    + (own.isEmpty() ? "" : ", virtual servers with their own stores: " + own.size())
                    + "; " + changes;
            LOG.info("configuration reloaded: {}", summary);
            return summary;
        }

        /** Closes everything built unless committed, newest first; nothing in use is touched. */
        @Override
        public void close() {
            built.close();
        }
    }

    /** A port a virtual server moved away from and that still answers. */
    private record Draining(int virtualServer, PortKind kind, String host, int port) {}

    /**
     * Refuses a port another virtual server, or another of its kinds, still drains on the same protocol: it cannot be
     * bound until that one is closed. Moving back to one's own draining port is fine: that socket listens again.
     */
    private void drainingPorts(VirtualServers next) {
        List<Draining> draining = new ArrayList<>();
        for (VirtualServerSockets.Port p : udpAgent.ports()) {
            if (p.state() == VirtualServerSockets.State.DRAINING) {
                draining.add(new Draining(p.virtualServer(), PortKind.ACCOUNTING, p.host(), p.port()));
            }
        }
        if (authAgent != null) {
            for (VirtualServerSockets.Port p : authAgent.ports()) {
                if (p.state() == VirtualServerSockets.State.DRAINING) {
                    draining.add(new Draining(p.virtualServer(), PortKind.AUTH, p.host(), p.port()));
                }
            }
        }
        List<Listeners.Port> streams = new ArrayList<>();
        if (radsecAgent != null) {
            streams.addAll(radsecAgent.ports());
        }
        if (tacacsAgent != null) {
            streams.addAll(tacacsAgent.ports());
        }
        for (Listeners.Port p : streams) {
            if (p.state() == Listeners.State.DRAINING) {
                draining.add(new Draining(p.virtualServer(), p.kind(), p.host(), p.port()));
            }
        }
        for (VirtualServers.VirtualServer v : next.all()) {
            if (v.index() == 0) {
                continue;
            }
            for (java.util.Map.Entry<PortKind, Integer> e : v.ports().entrySet()) {
                PortKind kind = e.getKey();
                int port = e.getValue();
                for (Draining d : draining) {
                    if (port > 0
                            && d.port() == port
                            && d.kind().protocol.equals(kind.protocol)
                            && overlap(d.host(), v.host())
                            && !(d.virtualServer() == v.index() && d.kind() == kind)) {
                        VirtualServers.VirtualServer holder = currentServers.byIndex(d.virtualServer());
                        String who = holder == null ? "a removed virtual server" : "virtual server " + holder.name();
                        String close = holder == null
                                ? "a restart"
                                : "POST /virtual-servers/" + holder.name() + "/ports/" + port + "/close";
                        throw new ConfigException("virtual-server." + v.name() + "." + kind.key + ": "
                                + kind.protocol.toUpperCase(java.util.Locale.ROOT) + " port " + port
                                + " is still draining for " + who + " (a port it moved away from): close it first, "
                                + close + "; nothing was reloaded");
                    }
                }
            }
        }
    }

    /** The virtual servers the last check started from: whose draining port is whose. */
    private VirtualServers currentServers;

    /** Whether two listen addresses take the same port: the same, or one of them every address. */
    private static boolean overlap(String a, String b) {
        return a.equals(b) || wildcard(a) || wildcard(b);
    }

    private static boolean wildcard(String host) {
        return host.isEmpty() || host.equals("0.0.0.0") || host.equals("::") || host.equals("[::]");
    }

    /** Closes the own handlers of removed virtual servers once requests already with the workers are decided. */
    private static void retire(List<AccessHandler> handlers, Duration grace) {
        if (handlers.isEmpty()) {
            return;
        }
        java.util.concurrent.CompletableFuture.delayedExecutor(
                        grace.toMillis(), java.util.concurrent.TimeUnit.MILLISECONDS)
                .execute(() -> handlers.forEach(h -> {
                    if (h instanceof AutoCloseable c) {
                        CloseHelper.quietClose(c);
                    }
                }));
    }
}

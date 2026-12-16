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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;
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
            TacacsAgent tacacsAgent,
            Dictionary dictionary,
            int workers) {
        this.directory = directory;
        this.registry = registry;
        this.handler = handler;
        this.handlers = handlers;
        this.authAgent = authAgent;
        this.udpAgent = udpAgent;
        this.tacacsAgent = tacacsAgent;
        this.dictionary = dictionary;
        this.workers = workers;
    }

    /**
     * What a reload of {@code raw} refuses before it changes anything: virtual servers and ports that change with a
     * restart only. Nothing is built.
     *
     * @param streamEntries the NAS entries reached over RadSec, DTLS, TCP or TACACS+ and their virtual servers
     * @return the virtual servers {@code raw} defines, indexes kept
     */
    VirtualServers check(Config raw, VirtualServers current, Map<String, Integer> streamEntries) {
        VirtualServers.VirtualServer first = current.get(0);
        // ADR 0074, V5a: virtual servers come and go and move their ports with a reload; default's ports do not
        VirtualServers next = VirtualServers.from(raw, first.host(), first.accountingPort(), first.authPort(), current);
        java.util.Set<String> names = new TreeSet<>();
        current.all().forEach(v -> names.add(v.name()));
        next.all().forEach(v -> names.add(v.name()));
        for (String name : names) { // V5b: listeners change with their stream NAS entries, at a restart
            VirtualServers.VirtualServer was = current.named(name);
            VirtualServers.VirtualServer now = next.named(name);
            if (!peerPorts(was).equals(peerPorts(now))
                    || !pools(was).equals(pools(now))
                    || (was != null
                            && now != null
                            && was.streams()
                            && !was.host().equals(now.host()))) {
                throw new ConfigException("virtual-server." + name + ": RadSec, TCP, DTLS and TACACS+ ports and their"
                        + " connection pools change with a restart, as the NAS entries using them do; nothing was"
                        + " reloaded");
            }
        }
        if (!streamEntries.isEmpty()) { // their open connections would be decided by another virtual server
            NasRegistry fresh = NasRegistry.configured(raw, current);
            Map<String, NasClient> byName = new HashMap<>();
            fresh.clients().forEach(c -> byName.put(c.name(), c));
            for (Map.Entry<String, Integer> e : new TreeMap<>(streamEntries).entrySet()) {
                NasClient now = byName.get(e.getKey());
                if (now == null || fresh.virtualServerOf(now) != e.getValue()) {
                    throw new ConfigException("nas." + e.getKey() + ": an entry reached over RadSec, DTLS, TCP or"
                            + " TACACS+ is removed or moved to another virtual server with a restart only, as its"
                            + " connections are bound to it; nothing was reloaded");
                }
            }
        }
        for (VirtualServers.VirtualServer v : next.all()) {
            if (v.index() > 0 && current.byIndex(v.index()) == null && VirtualServerProxy.own(raw, v.name())) {
                throw new ConfigException("virtual-server." + v.name() + ".proxy: a new virtual server with proxy"
                        + " settings of its own starts with a restart; nothing was reloaded");
            }
        }
        for (VirtualServers.VirtualServer v : current.all()) {
            if (next.byIndex(v.index()) == null) {
                continue; // removed
            }
            boolean ownNow = handlers != null && handlers.forVirtualServer(v.index()) != handler;
            if (v.index() > 0 && authAgent != null && VirtualServerAuth.own(raw, v.name()) != ownNow) {
                throw new ConfigException("virtual-server." + v.name() + ".auth: a virtual server gets or gives up"
                        + " authentication settings of its own with a restart only; nothing was reloaded");
            }
        }
        return next;
    }

    /** A virtual server's RadSec, TCP and DTLS ports, the same for one without them and one that is not there. */
    private static Map<PortKind, Integer> peerPorts(VirtualServers.VirtualServer v) {
        return v == null || v.index() == 0 ? Map.of() : v.peerPorts(); // default's are the transports' own
    }

    /** A virtual server's connection pool sizes, the same for one without them and one that is not there. */
    private static Map<ConnectionPool, Integer> pools(VirtualServers.VirtualServer v) {
        return v == null || v.index() == 0 ? Map.of() : v.pools(); // default's are the transports' own
    }

    /**
     * Checks {@code raw} and builds everything it needs; nothing is in use until {@link Plan#commit}. Whatever was
     * built before a step that fails is closed again before the failure is thrown.
     */
    Plan prepare(Config raw, VirtualServers current, Map<String, Integer> streamEntries) {
        Plan plan = new Plan(raw, current, check(raw, current, streamEntries));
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
        /** What this plan built and must close unless committed, in the order built. */
        private final List<AutoCloseable> built = new ArrayList<>();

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
        private boolean committed;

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
            built.add(c);
            return c;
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
        }

        /** The handlers by index: a removed virtual server's own retired, a new one's built from {@code raw}. */
        private void buildHandlers() {
            nextHandlers = new AccessHandler[next.size()];
            for (int i = 0; i < nextHandlers.length; i++) {
                AccessHandler was = i < handlers.size() ? handlers.forVirtualServer(i) : handler;
                if (i > 0 && next.byIndex(i) == null && was != handler) {
                    retired.add(was); // a removed virtual server's own: closed once the workers let go of it
                    was = handler;
                }
                nextHandlers[i] = was;
            }
            for (VirtualServers.VirtualServer v : next.all()) {
                boolean added = v.index() > 0 && current.byIndex(v.index()) == null;
                if (added && handler instanceof StoreAccessHandler defaults && VirtualServerAuth.own(raw, v.name())) {
                    Config view = VirtualServerAuth.of(raw, v.name());
                    AuthStores ownStores = built(AuthStores.from(
                            view, workers, dictionary, defaults.stores().plugins()));
                    StoreAccessHandler h = new StoreAccessHandler(ownStores, dictionary, System::currentTimeMillis);
                    built.set(
                            built.size() - 1,
                            h); // ownStores, the last built: closed with its handler from now on, once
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
            committed = true; // from here on, what was built belongs to what uses it
            int before = registry.clients().size();
            directory.publish(next); // the agent, the workers and CoA see the new virtual servers at once
            if (nextHandlers != null) {
                handlers.replace(nextHandlers);
            }
            registry.replace(fresh);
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
            retire(retired, retireGrace);
            String summary = "NAS entries: " + fresh.clients().size() + " (were " + before + ")"
                    + ", virtual servers: " + next.all().size() + " (were "
                    + current.all().size() + ")"
                    + (stores != null ? ", stores: " + String.join(", ", nextStores.order()) : "")
                    + (nextTacacs != null ? ", TACACS+ rules: " + nextTacacs.size() : "")
                    + (own.isEmpty() ? "" : ", virtual servers with their own stores: " + own.size());
            LOG.info("configuration reloaded: {}", summary);
            return summary;
        }

        /** Closes everything built unless committed, newest first; nothing in use is touched. */
        @Override
        public void close() {
            if (committed) {
                return;
            }
            for (int i = built.size() - 1; i >= 0; i--) {
                CloseHelper.quietClose(built.get(i));
            }
            built.clear();
        }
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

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
import java.util.Map;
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
    private final CoaRelay coaRelay; // null without one

    /** Each virtual server's proxy settings as running, by name (ADR 0078): what a reload compares with. */
    private volatile Map<String, java.util.SortedMap<String, String>> proxySettings = Map.of();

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
            int workers,
            CoaRelay coaRelay) {
        this.coaRelay = coaRelay;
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
        }
        return next;
    }

    /**
     * Builds and closes again each virtual server's own identity stores of {@code raw}, as a reload would build them:
     * one that does not open is refused, named by its virtual server's key.
     */
    /**
     * Refuses {@code raw} when a pool of {@code default}'s or of a virtual server's own authentication settings does
     * not parse (a range that is no range, a lease that is no duration), has no database, or clashes with a pool of
     * another's in the same database: the same name, or an address or prefix both would give out ({@code ip_pool} is
     * keyed by pool and address, so two pools could hand out one address twice). The write API's check (V6c) then
     * refuses the change instead of storing what no reload would apply (ADR 0079). Touches no database.
     */
    static void poolsValid(Config raw, VirtualServers next) {
        record Defined(String owner, String key, String database, IpPools.Pool pool) {}
        List<Defined> all = new ArrayList<>();
        for (VirtualServers.VirtualServer v : next.all()) {
            boolean own = v.index() > 0 && VirtualServerAuth.own(raw, v.name());
            if (v.index() > 0 && !own) {
                continue; // default's pools
            }
            Config view = own ? VirtualServerAuth.of(raw, v.name()) : raw;
            String scope = own ? "virtual-server." + v.name() + "." : "";
            try {
                Map<String, IpPools.Pool> pools = IpPools.definitions(view);
                if (!pools.isEmpty()) {
                    view.string("auth.pool.sql.url"); // required: refused here, not at the reload
                }
                pools.values()
                        .forEach(p -> all.add(new Defined(
                                v.name(),
                                scope + "auth.pool." + p.name() + ".",
                                view.string("auth.pool.sql.url", ""),
                                p)));
            } catch (ConfigException e) {
                String m = e.getMessage();
                throw new ConfigException(m.startsWith("auth.") ? scope + m : m, e);
            }
        }
        for (int i = 0; i < all.size(); i++) {
            for (int j = 0; j < i; j++) {
                Defined a = all.get(i);
                Defined b = all.get(j);
                if (!a.database().equals(b.database())) {
                    continue;
                }
                if (a.pool().name().equals(b.pool().name())) {
                    throw new ConfigException(
                            a.key() + "range: pool " + a.pool().name() + " is " + b.owner()
                                    + "'s already; pool names are unique across virtual servers");
                }
                String shared = IpPools.shared(a.pool(), b.pool());
                if (shared != null) {
                    throw new ConfigException(a.key() + (a.pool().prefixes().isEmpty() ? "range" : "prefix") + ": "
                            + shared + " is in pool " + b.pool().name() + " of " + b.owner()
                            + " too; two pools would give it out twice");
                }
            }
        }
    }

    /**
     * Refuses {@code raw} when proxy settings of {@code default} or of a virtual server would not build (a realm naming
     * a server group that does not exist, a rewrite the dictionary does not know, a home server name used twice), or
     * change what only a restart changes (the CoA relay's listener, proxying without authentication): the write API's
     * check (V6c) then refuses the change instead of storing what no reload would apply (ADR 0078). Nothing is opened.
     */
    void proxiesValid(Config raw, VirtualServers next) {
        ProxyConfig defaults = ProxyConfig.from(raw);
        ProxyConfig[] own = VirtualServerProxy.from(raw, next);
        if (authAgent == null) {
            if (defaults.enabled() || java.util.Arrays.stream(own).anyMatch(c -> c != null && c.enabled())) {
                throw new ConfigException("proxy.enabled: needs server.auth.enabled, which changes with a restart");
            }
            return;
        }
        boolean relay = coaRelay != null;
        if (defaults.coaRelay() != relay || (relay && defaults.coaPort() != coaRelay.configuredPort())) {
            throw new ConfigException("proxy.coa.port: the CoA relay's listener (proxy.coa.port, and whether a home"
                    + " server relays CoA at all) changes with a restart");
        }
        compileRewrites(defaults, "");
        for (VirtualServers.VirtualServer v : next.all()) {
            if (v.index() < own.length && own[v.index()] != null) {
                compileRewrites(own[v.index()], "virtual-server." + v.name() + ".");
            }
        }
    }

    private void compileRewrites(ProxyConfig config, String prefix) {
        for (ProxyConfig.Realm realm : config.realms()) {
            if (realm.rewrite().any()) {
                if (dictionary == null) {
                    throw new ConfigException(prefix + "realm." + realm.name() + ": rewriting needs the dictionary");
                }
                realm.rewrite().compile(dictionary, prefix + "realm " + realm.name() + ": ");
            }
        }
    }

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

    /** The proxy settings the server started with (ADR 0078): a reload replaces only the proxies whose settings change. */
    void proxiesStartedWith(Config config) {
        proxySettings = proxySettingsOf(config);
    }

    private static Map<String, java.util.SortedMap<String, String>> proxySettingsOf(Config config) {
        Map<String, java.util.SortedMap<String, String>> out = new java.util.HashMap<>();
        out.put(VirtualServers.DEFAULT, VirtualServerProxy.settings(config, VirtualServers.DEFAULT));
        for (String name : config.names("virtual-server")) {
            out.put(name, VirtualServerProxy.settings(config, name));
        }
        return Map.copyOf(out);
    }

    /**
     * Checks {@code raw} and builds everything it needs; nothing is in use until {@link Plan#commit}. Whatever was
     * built before a step that fails is closed again before the failure is thrown.
     */
    Plan prepare(Config raw, VirtualServers current, RestartOnly restartOnly) {
        VirtualServers next = check(raw, current, restartOnly);
        poolsValid(raw, next); // pools that clash are refused by a reload too, not only before a write (ADR 0079)
        Plan plan = new Plan(raw, current, next);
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
        /** The proxies once committed (ADR 0078): default's, and every virtual server's by index. */
        private ProxyConfig nextDefaults;

        private ProxyConfig[] nextOwn;
        private Proxy nextDefault;
        private Proxy[] nextProxies;
        private boolean defaultsChanged;
        private final List<Integer> ownChanged = new ArrayList<>();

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
            buildProxies();
        }

        /**
         * The proxies whose settings changed, built and opened anew (ADR 0078); those unchanged kept as they are. A
         * setting that does not build refuses the reload before anything changed.
         */
        private void buildProxies() {
            ProxyConfig defaults = ProxyConfig.from(raw);
            if (authAgent == null) {
                if (defaults.enabled()
                        || java.util.Arrays.stream(VirtualServerProxy.from(raw, next))
                                .anyMatch(c -> c != null && c.enabled())) {
                    throw new ConfigException("proxy.enabled: needs server.auth.enabled, which changes with a restart;"
                            + " nothing was reloaded");
                }
                return;
            }
            ProxyConfig[] own = VirtualServerProxy.from(raw, next); // names, pools and home servers checked
            boolean relay = coaRelay != null;
            if (defaults.coaRelay() != relay || (relay && defaults.coaPort() != coaRelay.configuredPort())) {
                throw new ConfigException("proxy.coa.port: the CoA relay's listener (proxy.coa.port, and whether a home"
                        + " server relays CoA at all) changes with a restart; nothing was reloaded");
            }
            Map<String, java.util.SortedMap<String, String>> running = proxySettings;
            defaultsChanged = !VirtualServerProxy.settings(raw, VirtualServers.DEFAULT)
                            .equals(running.getOrDefault(
                                    VirtualServers.DEFAULT, java.util.Collections.emptySortedMap()))
                    && (defaults.enabled() || authAgent.nextProxy() != null); // none before and none after: no change
            nextDefaults = defaults;
            nextOwn = own;
            nextDefault = !defaultsChanged ? authAgent.nextProxy() : defaults.enabled() ? opened(defaults) : null;
            nextProxies = new Proxy[next.size()];
            nextProxies[0] = nextDefault;
            for (int i = 1; i < nextProxies.length; i++) {
                VirtualServers.VirtualServer v = next.byIndex(i);
                if (v == null) {
                    continue; // removed: nothing new reaches its index
                }
                if (own[i] == null) {
                    nextProxies[i] = nextDefault; // default's realms
                } else if (current.byIndex(i) != null
                        && VirtualServerProxy.settings(raw, v.name())
                                .equals(running.getOrDefault(v.name(), java.util.Collections.emptySortedMap()))) {
                    nextProxies[i] = authAgent.nextProxy(i); // its own, unchanged: kept with its connections
                } else {
                    nextProxies[i] = own[i].enabled() ? opened(own[i]) : null;
                    ownChanged.add(i);
                }
            }
        }

        /** A proxy of {@code config}, its socket open, closed again unless the plan is committed. */
        private Proxy opened(ProxyConfig config) {
            Proxy p = built(new Proxy(config, authAgent, config.requireMessageAuthenticator(), dictionary));
            try {
                authAgent.open(p);
            } catch (java.io.IOException e) {
                throw new ConfigException(
                        "proxy: the socket to the home servers does not open: " + e.getMessage()
                                + "; nothing was reloaded",
                        e);
            }
            return p;
        }

        /** The new proxies in use: the agent takes them first in its next round; inner proxies and the CoA relay too. */
        private void useProxies() {
            if (authAgent == null) {
                return;
            }
            authAgent.replaceProxies(nextDefault, nextProxies);
            AccessHandler[] byIndex = nextHandlers;
            if (defaultsChanged) {
                InnerProxy inner = nextDefaults.enabled() && nextDefaults.inner() ? new InnerProxy(nextDefaults) : null;
                if (stores != null) {
                    stores.proxyInner(inner); // ADR 0044: default's inner users go to its new realms
                }
                for (int i = 1; byIndex != null && i < byIndex.length; i++) {
                    if (nextOwn[i] == null && byIndex[i] != handler && byIndex[i] instanceof StoreAccessHandler s) {
                        s.proxyInner(inner); // its own stores, default's realms
                    }
                }
                if (coaRelay != null) {
                    coaRelay.config(nextDefaults);
                }
            }
            for (int i : ownChanged) {
                ProxyConfig c = nextOwn[i];
                if (byIndex != null && byIndex[i] != handler && byIndex[i] instanceof StoreAccessHandler s) {
                    s.proxyInner(c.enabled() && c.inner() ? new InnerProxy(c) : null); // never default's realms
                }
            }
            proxySettings = proxySettingsOf(raw);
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
            String changes = ReloadSummary.of( // before the registry and the stores are replaced
                    current,
                    next,
                    registry,
                    fresh,
                    stores != null ? stores.stores().order() : List.of(),
                    stores != null ? nextStores.order() : List.of());
            useProxies(); // before the directory: a new virtual server's first request finds its own proxy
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
                    + (defaultsChanged || !ownChanged.isEmpty()
                            ? ", proxies replaced: " + (defaultsChanged ? "default" : "")
                                    + (defaultsChanged && !ownChanged.isEmpty() ? ", " : "")
                                    + String.join(
                                            ", ",
                                            ownChanged.stream()
                                                    .map(i -> next.byIndex(i).name())
                                                    .toList())
                            : "")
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

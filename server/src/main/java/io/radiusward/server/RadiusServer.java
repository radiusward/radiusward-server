/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.aeron.driver.MediaDriver;
import io.radiusward.common.logging.NonBlockingQueueFullPolicy;
import io.radiusward.common.management.Health;
import io.radiusward.common.management.JsonWriter;
import io.radiusward.common.management.JvmMetrics;
import io.radiusward.common.management.PrometheusWriter;
import io.radiusward.radius.dictionary.Dictionary;
import org.agrona.CloseHelper;
import org.agrona.concurrent.AgentRunner;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * A running RADIUS server: embedded Aeron media driver, the UDP agent and the cluster client agent connected by two
 * ring buffers, on one thread ({@code shared}) or two ({@code dedicated}).
 */
public final class RadiusServer implements AutoCloseable {

    private static final Logger LOG = LogManager.getLogger(RadiusServer.class);

    private final ServerConfig config;
    private final ServerStats stats;
    private final MediaDriver driver;
    private final UdpAgent udpAgent;
    private final AuthAgent authAgent;
    private final AuthStats authStats;
    private final AccessHandler handler;
    private final AgentRunner[] runners;
    private final ClusterReservations reservations; // null without authentication
    private volatile boolean draining;

    /**
     * Reports not ready from now on while still answering, so a load balancer stops sending new requests before the
     * RADIUS server closes (ADR 0062); requests in flight finish instead of costing the NAS a retransmission.
     */
    public void drain() {
        draining = true;
    }

    private final RadsecAgent radsecAgent;
    private final TacacsAgent tacacsAgent;
    private final DynamicAuthorization dynamicAuthorization;
    private final CoaService coaService;
    private final CoaApi coaApi;
    private final java.util.List<AccessWorker> workers;
    private final Dictionary dictionary;
    private final NasRegistry registry;
    private Tracer tracer;
    private final StoreSweep sweep;
    private final CoaRelay coaRelay;
    private final DynamicClients dynamicClients;
    private volatile VirtualServers virtualServers; // replaced by a reload (V5a)
    private final VirtualServerStats virtualServerStats;
    private final VirtualServerHandlers virtualServerHandlers; // null without authentication
    /** Builds the handler of a virtual server with authentication settings of its own; {@code null}: none. */
    private final java.util.function.BiFunction<Dictionary, VirtualServers.VirtualServer, AccessHandler> ownHandlers;
    /** Who each virtual server index is, shared by the agent, the workers and CoA: one write per reload. */
    private final VirtualServerDirectory directory;

    /** What {@link ServerAssembly} built and started; {@code null} for what is not configured. */
    record Parts(
            ServerConfig config,
            ServerStats stats,
            MediaDriver driver,
            UdpAgent udpAgent,
            AuthAgent authAgent,
            AuthStats authStats,
            AccessHandler handler,
            java.util.List<AgentRunner> runners,
            ClusterReservations reservations,
            RadsecAgent radsecAgent,
            java.util.List<AccessWorker> workers,
            NasRegistry registry,
            Dictionary dictionary,
            DynamicClients dynamicClients,
            DynamicAuthorization dynamicAuthorization,
            CoaService coaService,
            StoreSweep sweep,
            CoaApi coaApi,
            CoaRelay coaRelay,
            TacacsAgent tacacsAgent,
            VirtualServers virtualServers,
            VirtualServerStats virtualServerStats,
            VirtualServerHandlers virtualServerHandlers,
            java.util.function.BiFunction<Dictionary, VirtualServers.VirtualServer, AccessHandler> ownHandlers,
            VirtualServerDirectory directory) {}

    RadiusServer(Parts p) {
        this.config = p.config();
        this.stats = p.stats();
        this.driver = p.driver();
        this.udpAgent = p.udpAgent();
        this.authAgent = p.authAgent();
        this.authStats = p.authStats();
        this.handler = p.handler();
        this.runners = p.runners().toArray(AgentRunner[]::new);
        this.reservations = p.reservations();
        this.radsecAgent = p.radsecAgent();
        this.tacacsAgent = p.tacacsAgent();
        this.workers = java.util.List.copyOf(p.workers());
        this.registry = p.registry();
        this.dictionary = p.dictionary();
        this.dynamicClients = p.dynamicClients();
        this.dynamicAuthorization = p.dynamicAuthorization();
        this.coaService = p.coaService();
        this.sweep = p.sweep();
        this.coaApi = p.coaApi();
        this.coaRelay = p.coaRelay();
        this.virtualServers = p.virtualServers();
        this.virtualServerStats = p.virtualServerStats();
        this.virtualServerHandlers = p.virtualServerHandlers();
        this.ownHandlers = p.ownHandlers();
        this.directory = p.directory();
    }

    /** An accounting-only RADIUS server. */
    public static RadiusServer launch(ServerConfig config, NasRegistry registry) {
        return builder(config, registry).start();
    }

    /**
     * A RADIUS server with more than accounting: {@code RadiusServer.builder(config, registry).auth(auth).handler(handler)
     * .radsec(..).coa(..).proxy(..).start()}; every part is off unless given.
     */
    public static Builder builder(ServerConfig config, NasRegistry registry) {
        return new Builder(config, registry);
    }

    public static final class Builder {
        private final ServerConfig config;
        private final NasRegistry registry;
        private AuthConfig auth = AuthConfig.DISABLED;
        private java.util.function.Function<Dictionary, AccessHandler> handlerFactory = dictionary -> null;
        private RadsecConfig radsec = RadsecConfig.DISABLED;
        private TacacsConfig tacacs = TacacsConfig.DISABLED;
        private CoaConfig coa = CoaConfig.DISABLED;
        private ProxyConfig proxy = ProxyConfig.DISABLED;
        private VirtualServers virtualServers;
        private java.util.function.BiFunction<Dictionary, VirtualServers.VirtualServer, AccessHandler> ownHandlers;
        private ProxyConfig[] ownProxies;

        private Builder(ServerConfig config, NasRegistry registry) {
            this.config = config;
            this.registry = registry;
        }

        /** Answers Access-Requests when {@code auth} is enabled (Phase 5), on {@link AuthConfig#workers()} threads. */
        public Builder auth(AuthConfig auth) {
            this.auth = auth;
            return this;
        }

        /** Decides Access-Requests. */
        public Builder handler(AccessHandler handler) {
            this.handlerFactory = dictionary -> handler;
            return this;
        }

        /**
         * Decides Access-Requests with a handler made from the RADIUS server's dictionary (reply attributes are encoded with
         * it); closed with the RADIUS server when it is {@link AutoCloseable}.
         */
        public Builder handlerFactory(java.util.function.Function<Dictionary, AccessHandler> handlerFactory) {
            this.handlerFactory = handlerFactory;
            return this;
        }

        /** Listens for RadSec connections and DTLS when enabled (ADR 0034, ADR 0038). */
        public Builder radsec(RadsecConfig radsec) {
            this.radsec = radsec;
            return this;
        }

        /** TACACS+ (ADR 0070) when {@code tacacs} is enabled. */
        public Builder tacacs(TacacsConfig tacacs) {
            this.tacacs = tacacs;
            return this;
        }

        /** Sends CoA and Disconnect-Requests when enabled (ADR 0036). */
        public Builder coa(CoaConfig coa) {
            this.coa = coa;
            return this;
        }

        /** Proxies realms to home servers when enabled (ADR 0037). */
        public Builder proxy(ProxyConfig proxy) {
            this.proxy = proxy;
            return this;
        }

        /**
         * Virtual servers besides {@code default} on ports of their own (ADR 0074); the registry must have been made
         * from the same configuration ({@link NasRegistry#from}). Without: {@code default} only.
         */
        public Builder virtualServers(VirtualServers virtualServers) {
            this.virtualServers = virtualServers;
            return this;
        }

        /**
         * The handler of a virtual server with authentication settings of its own (ADR 0074, V2a); {@code null} from
         * the function: it decides with {@code default}'s.
         */
        public Builder virtualServerHandlers(
                java.util.function.BiFunction<Dictionary, VirtualServers.VirtualServer, AccessHandler> ownHandlers) {
            this.ownHandlers = ownHandlers;
            return this;
        }

        /**
         * The proxy settings of virtual servers with their own (ADR 0074, V2b), by index; {@code null} entries use
         * {@code default}'s ({@link VirtualServerProxy#from}).
         */
        public Builder virtualServerProxies(ProxyConfig[] ownProxies) {
            this.ownProxies = ownProxies;
            return this;
        }

        public RadiusServer start() {
            VirtualServers servers = virtualServers != null
                    ? virtualServers
                    : VirtualServers.only(config.listenHost(), config.listenPort(), auth.enabled() ? auth.port() : -1);
            return ServerAssembly.start(
                    config,
                    registry,
                    auth,
                    handlerFactory,
                    radsec,
                    coa,
                    proxy,
                    tacacs,
                    servers,
                    ownHandlers,
                    ownProxies);
        }
    }

    /**
     * The access handler of a RADIUS server with identity stores ({@code auth.stores}, ADR 0021): what {@code server} runs
     * with {@code server.auth.enabled=true}.
     */
    /**
     * A RADIUS server started from its settings, as the {@code server} command starts one: the server and its NAS
     * entries, authentication with the identity stores (and {@code plugins} given in code), RadSec, CoA, proxying and
     * the reject delay. What only a process needs (the management API, reload, tracing) is the caller's.
     */
    public static RadiusServer fromConfig(
            io.radiusward.common.config.Config config, NasRegistry registry, AuthPlugins plugins) {
        ServerConfig serverConfig = ServerConfig.from(config);
        AuthConfig auth = AuthConfig.from(config);
        java.time.Duration delay = rejectDelay(config); // a bad value fails before anything starts
        VirtualServers virtualServers = VirtualServers.from(
                config, serverConfig.listenHost(), serverConfig.listenPort(), auth.enabled() ? auth.port() : -1);
        java.time.Duration[] delays = new java.time.Duration[virtualServers.size()];
        for (VirtualServers.VirtualServer v : virtualServers.all()) {
            delays[v.index()] = rejectDelay(VirtualServerAuth.of(config, v.name())); // default's unless its own
        }
        RadiusServer server = builder(serverConfig, registry)
                .auth(auth)
                .handlerFactory(auth.enabled() ? storeHandler(config, auth, plugins) : dictionary -> null)
                .radsec(RadsecConfig.from(config, serverConfig.listenHost()))
                .tacacs(TacacsConfig.from(config, serverConfig.listenHost()))
                .coa(CoaConfig.from(config))
                .proxy(ProxyConfig.from(config))
                .virtualServers(virtualServers)
                .virtualServerProxies(VirtualServerProxy.from(config, virtualServers))
                .virtualServerHandlers((dictionary, v) -> VirtualServerAuth.own(config, v.name())
                        ? storeHandler(VirtualServerAuth.of(config, v.name()), auth, plugins)
                                .apply(dictionary)
                        : null)
                .start();
        for (VirtualServers.VirtualServer v : virtualServers.all()) { // V5e: a port the Service does not carry
            java.util.List<String> missing = server.notExposed(v);
            if (!missing.isEmpty()) {
                LOG.warn(
                        "virtual server {} listens on {}, which server.exposed.ports leaves out: NAS clients outside"
                                + " the pod cannot reach them; add them to the Service",
                        v.name(),
                        String.join(", ", missing));
            }
        }
        server.rejectDelay(delay);
        for (int i = 1; i < delays.length; i++) {
            server.rejectDelay(i, delays[i]);
        }
        return server;
    }

    public static java.util.function.Function<Dictionary, AccessHandler> storeHandler(
            io.radiusward.common.config.Config config, AuthConfig auth) {
        return storeHandler(config, auth, AuthPlugins.NONE);
    }

    /**
     * As {@link #storeHandler(io.radiusward.common.config.Config, AuthConfig)}, with identity stores and credential
     * verifiers given in code next to the plug-ins: an embedded server's or a test's own.
     */
    public static java.util.function.Function<Dictionary, AccessHandler> storeHandler(
            io.radiusward.common.config.Config config, AuthConfig auth, AuthPlugins plugins) {
        return dictionary -> {
            AccessPolicies policies = AccessPolicies.from(config, dictionary);
            StoreAccessHandler handler = new StoreAccessHandler(
                    AuthStores.from(config, auth.workers(), dictionary, plugins),
                    dictionary,
                    System::currentTimeMillis);
            handler.policies(policies);
            return handler;
        };
    }

    public ServerStats stats() {
        return stats;
    }

    public ServerConfig config() {
        return config;
    }

    /** UDP port actually bound; waits briefly for the agent thread to bind. */
    public int radiusPort() {
        awaitBound(() -> stats.bound());
        return udpAgent.localPort();
    }

    /** Waits up to 5 s for an agent to bind its socket (agents start on their own threads). */
    private static void awaitBound(java.util.function.BooleanSupplier bound) {
        long deadline = System.nanoTime() + 5_000_000_000L;
        while (!bound.getAsBoolean() && System.nanoTime() < deadline) {
            java.util.concurrent.locks.LockSupport.parkNanos(1_000_000L); // at start only: never a busy spin
        }
    }

    public AuthStats authStats() {
        return authStats;
    }

    /** Access-Request port actually bound, -1 when authentication is off; waits briefly for the bind. */
    public int authPort() {
        if (authAgent == null) {
            return -1;
        }
        awaitBound(() -> authStats.bound());
        return authAgent.localPort();
    }

    /** RadSec port actually bound, -1 without RadSec; waits briefly for the bind. */
    public int radsecPort() {
        if (radsecAgent == null) {
            return -1;
        }
        awaitBound(() -> radsecAgent.bound() || radsecAgent.failed());
        return radsecAgent.localPort();
    }

    /** A plain TCP port actually bound (authentication or accounting), -1 without it; waits briefly for the bind. */
    public int tcpPort(boolean authentication) {
        if (radsecAgent == null) {
            return -1;
        }
        awaitBound(() -> radsecAgent.bound() || radsecAgent.failed());
        return radsecAgent.localTcpPort(authentication);
    }

    /** DTLS port actually bound, -1 without DTLS; waits briefly for the bind. */
    public int dtlsPort() {
        if (radsecAgent == null) {
            return -1;
        }
        awaitBound(() -> radsecAgent.bound() || radsecAgent.failed());
        return radsecAgent.localDtlsPort();
    }

    /** The TACACS+ port actually bound, over TLS or plain, -1 without it; waits briefly for the bind. */
    public int tacacsPort(boolean tls) {
        if (tacacsAgent == null) {
            return -1;
        }
        awaitBound(() -> tacacsAgent.bound() || tacacsAgent.failed());
        return tacacsAgent.localPort(tls);
    }

    TacacsAgent tacacsAgent() {
        return tacacsAgent;
    }

    /** The CoA relay's port, -1 without it (ADR 0043). */
    public int coaRelayPort() {
        return coaRelay == null ? -1 : coaRelay.port();
    }

    CoaRelay coaRelay() {
        return coaRelay;
    }

    RadsecAgent radsecAgent() {
        return radsecAgent;
    }

    /** CoA and Disconnect (ADR 0036), {@code null} unless {@code coa.enabled}. */
    public CoaService coa() {
        return coaService;
    }

    /** {@code auth.reject.delay} (ADR 0057): 1 s by default, at most 5 s. */
    public static java.time.Duration rejectDelay(io.radiusward.common.config.Config raw) {
        java.time.Duration d = raw.duration("auth.reject.delay", java.time.Duration.ofSeconds(1));
        if (d.isNegative() || d.compareTo(java.time.Duration.ofSeconds(5)) > 0) {
            throw new io.radiusward.common.config.ConfigException("auth.reject.delay: 0s to 5s");
        }
        return d;
    }

    private AuthLog authLog;

    /** The authentication log ({@code auth.log.*}, ADR 0058) for every worker; not changed by a reload. */
    public void authLog(io.radiusward.common.config.Config raw) {
        AuthLog log = AuthLog.from(raw);
        if (log == null) {
            return;
        }
        this.authLog = log;
        for (AccessWorker worker : workers) {
            worker.authLog(log);
        }
        if (tacacsAgent != null && tacacsAgent.authorizations() != null) {
            tacacsAgent.authorizations().authLog(log); // TACACS+ authorization decisions too
        }
    }

    /** Holds Access-Rejects decided here back for {@code delay} before they are sent (ADR 0057). */
    /** The reject delay of virtual server {@code index} (ADR 0074, V2a): its own or {@code default}'s. */
    public void rejectDelay(int index, java.time.Duration delay) {
        if (authAgent != null) {
            authAgent.rejectDelay(index, delay);
        }
    }

    public void rejectDelay(java.time.Duration delay) {
        if (authAgent != null) {
            authAgent.rejectDelay(delay);
        }
    }

    /**
     * Per-request traces of Access-Requests ({@code trace.*}, ADR 0052) on every worker.
     *
     * @return the {@code /trace} API for the management server, {@code null} without {@code trace.api.token}
     */
    public com.sun.net.httpserver.HttpHandler trace(io.radiusward.common.config.Config raw) {
        if (dictionary == null) {
            return null;
        }
        Tracer tracer = Tracer.from(raw, dictionary);
        this.tracer = tracer;
        for (AccessWorker worker : workers) {
            worker.tracer(tracer);
        }
        ApiTokens tokens = ApiTokens.of("trace.api.token", raw.string("trace.api.token", ""), virtualServers);
        return tokens.any() ? tracer.api(tokens) : null; // or a virtual server's own token (ADR 0074, V4c)
    }

    /**
     * What a reload of {@code raw} refuses before it changes anything: virtual servers and ports that change with a
     * restart only (ADR 0074). Nothing is opened or kept; the write API checks a change with it first (V6c).
     */
    public synchronized void checkReload(io.radiusward.common.config.Config raw) {
        checkedReload(raw, virtualServers);
    }

    /**
     * The NAS entries reached over RadSec, DTLS, TCP or TACACS+ and their virtual servers, as read at start: their
     * connections are bound to them, so they change with a restart only.
     */
    private volatile java.util.Map<String, Integer> streamEntries = java.util.Map.of();

    void streamEntries(java.util.Map<String, Integer> entries) {
        this.streamEntries = java.util.Map.copyOf(entries);
    }

    private VirtualServers checkedReload(io.radiusward.common.config.Config raw, VirtualServers current) {
        VirtualServers.VirtualServer first = current.get(0);
        // ADR 0074, V5a: virtual servers come and go and move their ports with a reload; default's ports do not
        VirtualServers next = VirtualServers.from(raw, first.host(), first.accountingPort(), first.authPort(), current);
        java.util.Set<String> names = new java.util.TreeSet<>();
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
                throw new io.radiusward.common.config.ConfigException("virtual-server." + name + ": RadSec, TCP,"
                        + " DTLS and TACACS+ ports and their connection pools change with a restart, as the NAS"
                        + " entries using them do; nothing was reloaded");
            }
        }
        if (!streamEntries.isEmpty()) { // their open connections would be decided by another virtual server
            NasRegistry fresh = NasRegistry.configured(raw, current);
            java.util.Map<String, NasClient> byName = new java.util.HashMap<>();
            fresh.clients().forEach(c -> byName.put(c.name(), c));
            for (java.util.Map.Entry<String, Integer> e : new java.util.TreeMap<>(streamEntries).entrySet()) {
                NasClient now = byName.get(e.getKey());
                if (now == null || fresh.virtualServerOf(now) != e.getValue()) {
                    throw new io.radiusward.common.config.ConfigException("nas." + e.getKey() + ": an entry reached"
                            + " over RadSec, DTLS, TCP or TACACS+ is removed or moved to another virtual server with a"
                            + " restart only, as its connections are bound to it; nothing was reloaded");
                }
            }
        }
        for (VirtualServers.VirtualServer v : next.all()) {
            if (v.index() > 0 && current.byIndex(v.index()) == null && VirtualServerProxy.own(raw, v.name())) {
                throw new io.radiusward.common.config.ConfigException("virtual-server." + v.name() + ".proxy: a new"
                        + " virtual server with proxy settings of its own starts with a restart; nothing was reloaded");
            }
        }
        for (VirtualServers.VirtualServer v : current.all()) {
            if (next.byIndex(v.index()) == null) {
                continue; // removed
            }
            boolean ownNow =
                    virtualServerHandlers != null && virtualServerHandlers.forVirtualServer(v.index()) != handler;
            if (v.index() > 0 && authAgent != null && VirtualServerAuth.own(raw, v.name()) != ownNow) {
                throw new io.radiusward.common.config.ConfigException("virtual-server." + v.name() + ".auth: a"
                        + " virtual server gets or gives up authentication settings of its own with a restart only;"
                        + " nothing was reloaded");
            }
        }
        return next;
    }

    /**
     * Applies a reloaded configuration (ADR 0054): NAS entries, identity stores and their per-NAS settings, usage
     * counters, IP pools, TOTP, rules, the TACACS+ rules file (read again from where it is) and trace conditions. Everything is built first; a configuration that does not
     * load changes nothing. Listeners, RadSec/DTLS/TCP clients, the cluster, proxying and CoA keep their settings
     * until a restart.
     *
     * @return what was applied
     * @throws io.radiusward.common.config.ConfigException if the configuration does not load
     */
    public synchronized String reload(io.radiusward.common.config.Config raw) {
        VirtualServers current = virtualServers;
        VirtualServers next = checkedReload(raw, current);
        NasRegistry fresh = NasRegistry.configured(raw, current);
        java.time.Duration delay = rejectDelay(raw);
        java.time.Duration[] delays = new java.time.Duration[next.size()];
        java.util.List<StoreAccessHandler> ownStores = new java.util.ArrayList<>();
        java.util.List<AuthStores> ownNextStores = new java.util.ArrayList<>();
        java.util.List<AccessPolicies> ownPolicies = new java.util.ArrayList<>();
        java.util.List<AccessHandler> retired = new java.util.ArrayList<>();
        Built built = new Built();
        StoreAccessHandler stores = handler instanceof StoreAccessHandler h ? h : null;
        AuthStores nextStores = null;
        AccessPolicies policies = null;
        AccessHandler[] nextHandlers = null; // by index, a new virtual server's own built here (V5a)
        TacacsRulesFile tacacsRules = null;
        TacacsRules nextTacacs = null;
        try { // everything built for this reload is closed again if any of it fails: nothing left behind
            for (VirtualServers.VirtualServer v : next.all()) {
                io.radiusward.common.config.Config view = VirtualServerAuth.of(raw, v.name());
                delays[v.index()] = rejectDelay(view);
                if (current.byIndex(v.index()) != null
                        && virtualServerHandlers != null
                        && virtualServerHandlers.forVirtualServer(v.index()) != handler
                        && virtualServerHandlers.forVirtualServer(v.index()) instanceof StoreAccessHandler own) {
                    AuthStores ownNext = AuthStores.from(
                            view, workers.size(), dictionary, own.stores().plugins());
                    ownNextStores.add(ownNext); // closed by the rollback below if anything later fails
                    ownStores.add(own);
                    ownPolicies.add(AccessPolicies.from(view, dictionary));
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
                throw new io.radiusward.common.config.ConfigException(
                        "no NAS configured: add nas.<name>.address and nas.<name>.secret");
            }
            if (stores != null) {
                nextStores = AuthStores.from(
                        raw, workers.size(), dictionary, stores.stores().plugins());
                built.nextStores = nextStores;
                policies = AccessPolicies.from(raw, dictionary);
            }
            if (virtualServerHandlers != null) {
                nextHandlers = new AccessHandler[next.size()];
                for (int i = 0; i < nextHandlers.length; i++) {
                    AccessHandler was =
                            i < virtualServerHandlers.size() ? virtualServerHandlers.forVirtualServer(i) : handler;
                    if (i > 0 && next.byIndex(i) == null && was != handler) {
                        retired.add(was); // a removed virtual server's own: closed once the workers let go of it
                        was = handler;
                    }
                    nextHandlers[i] = was;
                }
                for (VirtualServers.VirtualServer v : next.all()) {
                    boolean added = v.index() > 0 && current.byIndex(v.index()) == null;
                    if (added
                            && handler instanceof StoreAccessHandler defaults
                            && VirtualServerAuth.own(raw, v.name())) {
                        try { // from the reloaded settings: the start-up ones do not know it
                            io.radiusward.common.config.Config view = VirtualServerAuth.of(raw, v.name());
                            StoreAccessHandler own = new StoreAccessHandler(
                                    AuthStores.from(
                                            view,
                                            workers.size(),
                                            dictionary,
                                            defaults.stores().plugins()),
                                    dictionary,
                                    System::currentTimeMillis);
                            own.policies(AccessPolicies.from(view, dictionary));
                            own.proxyInner(defaults.innerProxy()); // default's realms: it has none of its own
                            nextHandlers[v.index()] = own;
                        } finally {
                            built.handlers = nextHandlers;
                        }
                    } else if (added) {
                        nextHandlers[v.index()] = handler;
                    }
                }
            }
        } catch (RuntimeException e) {
            ownNextStores.forEach(AuthStores::close);
            if (built.nextStores != null) {
                built.nextStores.close();
            }
            if (built.handlers != null) {
                closeNew(built.handlers);
            }
            throw e;
        }
        int before = registry.clients().size();
        // every table by index grown before the registry can name a new index, sockets only after it
        directory.publish(next); // the agent, the workers and CoA see the new virtual servers at once
        if (nextHandlers != null) {
            virtualServerHandlers.replace(nextHandlers);
        }
        registry.replace(fresh);
        rejectDelay(delay);
        for (int i = 1; i < delays.length; i++) {
            if (delays[i] != null) { // null: an index a reload removed
                rejectDelay(i, delays[i]);
            }
        }
        for (int i = 0; i < ownStores.size(); i++) {
            ownStores.get(i).reload(ownNextStores.get(i), java.time.Duration.ofSeconds(30));
            ownStores.get(i).policies(ownPolicies.get(i));
        }
        if (stores != null) {
            stores.reload(nextStores, java.time.Duration.ofSeconds(30));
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
        this.virtualServers = next;
        retire(retired, retireGrace);
        String summary = "NAS entries: " + fresh.clients().size() + " (were " + before + ")"
                + ", virtual servers: " + next.all().size() + " (were "
                + current.all().size() + ")"
                + (stores != null ? ", stores: " + String.join(", ", nextStores.order()) : "")
                + (nextTacacs != null ? ", TACACS+ rules: " + nextTacacs.size() : "")
                + (ownStores.isEmpty() ? "" : ", virtual servers with their own stores: " + ownStores.size());
        LOG.info("configuration reloaded: {}", summary);
        return summary;
    }

    /** A virtual server's draining ports and the reason a new one failed (V5a), next to the one it listens on. */
    private static void otherPorts(JsonWriter json, java.util.List<VirtualServerSockets.Port> ports, int index) {
        StringBuilder draining = new StringBuilder();
        String failed = null;
        for (VirtualServerSockets.Port p : ports) {
            if (p.virtualServer() != index) {
                continue;
            }
            if (p.state() == VirtualServerSockets.State.DRAINING) {
                draining.append(draining.isEmpty() ? "" : ",").append(p.port());
            } else if (p.state() == VirtualServerSockets.State.FAILED) {
                failed = p.error();
            }
        }
        if (!draining.isEmpty()) {
            json.field("draining", draining.toString());
        }
        if (failed != null) {
            json.field("failed", failed);
        }
    }

    /** A virtual server's RadSec, TCP and DTLS ports, the same for one without them and one that is not there. */
    private static java.util.Map<PortKind, Integer> peerPorts(VirtualServers.VirtualServer v) {
        return v == null || v.index() == 0 ? java.util.Map.of() : v.peerPorts(); // default's are the transports' own
    }

    /**
     * A virtual server's connection pool (ADR 0074): its slots, the connections open in it and those refused since start
     * because it was full.
     */
    record Pool(int size, int open, long refused) {}

    /** Virtual server {@code v}'s pool {@code pool}; {@code null} when it has none (no such listener). */
    Pool pool(VirtualServers.VirtualServer v, ConnectionPool pool) {
        PeerSlots<?> slots = switch (pool) {
            case STREAMS -> radsecAgent == null ? null : radsecAgent.connections();
            case DTLS -> radsecAgent == null ? null : radsecAgent.associations();
            case TACACS -> tacacsAgent == null ? null : tacacsAgent.connections();
        };
        if (v == null || slots == null || slots.size(v.index()) == 0) {
            return null;
        }
        return new Pool(slots.size(v.index()), slots.open(v.index()), slots.refused(v.index()));
    }

    /** A virtual server's connection pool sizes, the same for one without them and one that is not there. */
    private static java.util.Map<ConnectionPool, Integer> pools(VirtualServers.VirtualServer v) {
        return v == null || v.index() == 0 ? java.util.Map.of() : v.pools(); // default's are the transports' own
    }

    private volatile ConfigDatabase configDatabase;

    /** The configuration database whose rows this server applies (ADR 0074, V6a); for {@code /state} and sources. */
    void configDatabase(ConfigDatabase database) {
        this.configDatabase = database;
    }

    /** Where virtual server {@code name} is defined: {@code file} ({@code default} too) or {@code database}. */
    public String source(String name) {
        ConfigDatabase database = configDatabase;
        return database != null && database.names().contains(name) ? "database" : "file";
    }

    /** The configuration database this server applies, {@code null} without one (for the write API, V6c). */
    ConfigDatabase configDatabase() {
        return configDatabase;
    }

    /** Request counts and when they were taken, by virtual server and socket: for requests per minute (V6d). */
    private final java.util.Map<String, long[]> lastRequests = new java.util.HashMap<>();

    /**
     * Every port of every virtual server as this server has it now (V6d): listening ones with their requests per
     * minute since the last call (UDP sockets) and whether {@code server.exposed.ports} has them, draining ones, and
     * new ones that failed to bind with why. For the configuration database's {@code server_port_state}.
     */
    synchronized java.util.List<ConfigDatabase.PortRow> portRows() {
        long now = System.nanoTime();
        VirtualServers servers = virtualServers;
        java.util.List<ConfigDatabase.PortRow> rows = new java.util.ArrayList<>();
        for (VirtualServers.VirtualServer v : servers.all()) {
            listening(v).forEach((port, what) -> {
                String[] p = port.split("/");
                int number = Integer.parseInt(p[0]);
                Long perMinute = switch (what) {
                    case ACCOUNTING ->
                        perMinute(v.index() + "/accounting", virtualServerStats.accounting(v.index()), now);
                    case AUTH -> perMinute(v.index() + "/auth", virtualServerStats.access(v.index()), now);
                    default -> null; // counted with the UDP socket of their kind
                };
                rows.add(new ConfigDatabase.PortRow(
                        0,
                        v.name(),
                        what.wireName,
                        v.host(),
                        number,
                        "listening",
                        null,
                        perMinute,
                        servers.exposed(number, p[1].equals("tcp")),
                        null));
            });
            others(rows, v, "accounting", udpAgent.ports());
            if (authAgent != null) {
                others(rows, v, "auth", authAgent.ports());
            }
        }
        return rows;
    }

    private static void others(
            java.util.List<ConfigDatabase.PortRow> rows,
            VirtualServers.VirtualServer v,
            String transport,
            java.util.List<VirtualServerSockets.Port> ports) {
        for (VirtualServerSockets.Port p : ports) {
            if (p.virtualServer() == v.index() && p.state() != VirtualServerSockets.State.LISTENING) {
                rows.add(new ConfigDatabase.PortRow(
                        0,
                        v.name(),
                        transport,
                        p.host(),
                        p.port(),
                        p.state().name().toLowerCase(java.util.Locale.ROOT),
                        p.error(),
                        null,
                        null,
                        null));
            }
        }
    }

    /** Requests per minute since the last sample of {@code key}; {@code null} for the first one. */
    private Long perMinute(String key, long count, long now) {
        long[] last = lastRequests.put(key, new long[] {count, now});
        if (last == null || now <= last[1]) {
            return null;
        }
        return (count - last[0]) * 60_000_000_000L / (now - last[1]);
    }

    /** What a reload built so far, for its rollback. */
    private static final class Built {
        AuthStores nextStores;
        AccessHandler[] handlers;
    }

    /** How long a removed virtual server's own handler stays open for requests already with the workers. */
    private volatile java.time.Duration retireGrace = java.time.Duration.ofSeconds(30);

    /** For tests: a shorter grace than 30 s before a removed virtual server's own handler closes. */
    void retireGrace(java.time.Duration grace) {
        this.retireGrace = grace;
    }

    /** Closes the own handlers of removed virtual servers once requests already with the workers are decided. */
    private static void retire(java.util.List<AccessHandler> handlers, java.time.Duration grace) {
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

    /** Closes the handlers a failed reload built for new virtual servers. */
    private void closeNew(AccessHandler[] built) {
        for (int i = 0; i < built.length; i++) {
            if (built[i] != null
                    && built[i] != handler
                    && (i >= virtualServerHandlers.size() || built[i] != virtualServerHandlers.forVirtualServer(i))
                    && built[i] instanceof AutoCloseable c) {
                CloseHelper.quietClose(c);
            }
        }
    }

    /**
     * Closes the port {@code port} virtual server {@code name} moved away from (V5a), on both sockets where it drains;
     * {@code false} for an unknown virtual server.
     */
    public boolean closePort(String name, int port) {
        VirtualServers.VirtualServer v = virtualServers.named(name);
        if (v == null || v.index() == 0) {
            return false;
        }
        udpAgent.closePort(v.index(), port);
        if (authAgent != null) {
            authAgent.closePort(v.index(), port);
        }
        return true;
    }

    /** Every socket of the virtual servers and its state: accounting, then authentication. */
    public java.util.List<VirtualServerSockets.Port> ports(String socket) {
        return socket.equals("auth") ? (authAgent == null ? java.util.List.of() : authAgent.ports()) : udpAgent.ports();
    }

    /** The CoA HTTP API for the management server ({@code /coa/}), {@code null} without {@code coa.api.token}. */
    public com.sun.net.httpserver.HttpHandler coaApi() {
        return coaApi;
    }

    public Health health() {
        for (AgentRunner runner : runners) {
            if (runner.isClosed()) {
                return Health.down("agent stopped");
            }
        }
        return Health.up("RADIUS server " + config.serverId() + " running");
    }

    /** Ready when the UDP socket is bound and the cluster session is up. */
    public Health ready() {
        if (draining) {
            return Health.down("draining before shutdown");
        }
        if (!stats.bound()) {
            return Health.down("RADIUS socket not bound");
        }
        if (authAgent != null && !authStats.bound()) {
            return Health.down("RADIUS authentication socket not bound");
        }
        if (radsecAgent != null && !radsecAgent.bound()) {
            return Health.down("RadSec socket not bound");
        }
        if (tacacsAgent != null && !tacacsAgent.bound()) {
            return Health.down("TACACS+ socket not bound");
        }
        if (!stats.connected()) {
            return Health.down("not connected to the cluster");
        }
        return Health.up("connected");
    }

    public String stateJson() {
        JsonWriter json = new JsonWriter()
                .field("component", "server")
                .field("serverId", config.serverId())
                .field("connected", stats.connected())
                .field("pending", stats.pending())
                .field("responseCache", stats.cacheSize())
                .object("packets");
        stats.counters().write(json);
        json.end();
        if (authAgent != null) {
            json.object("access").field("inFlight", authStats.inFlight()).field("replyCache", authStats.cached());
            authStats.counters().write(json);
            json.end();
        }
        json.object("virtualServers");
        for (VirtualServers.VirtualServer v : virtualServers.all()) {
            json.object(v.name())
                    .field("source", source(v.name()))
                    .field("host", v.host())
                    .object("accounting")
                    .field("port", udpAgent.localPort(v.index()))
                    .field("state", udpAgent.localPort(v.index()) >= 0 ? "listening" : "starting")
                    .field("requests", virtualServerStats.accounting(v.index()));
            otherPorts(json, udpAgent.ports(), v.index());
            json.end();
            if (authAgent != null) {
                json.object("auth")
                        .field("port", authAgent.localPort(v.index()))
                        .field("state", authAgent.localPort(v.index()) >= 0 ? "listening" : "starting")
                        .field("requests", virtualServerStats.access(v.index()));
                otherPorts(json, authAgent.ports(), v.index());
                json.end();
            }
            if (v.radsecPort() >= 0) { // V5b; default's are in the radsec block
                json.object("radsec")
                        .field("port", port(v, PortKind.RADSEC))
                        .field("state", port(v, PortKind.RADSEC) > 0 ? "listening" : "failed")
                        .end();
            }
            if (v.dtlsPort() >= 0) { // V5c
                json.object("dtls")
                        .field("port", port(v, PortKind.DTLS))
                        .field("state", port(v, PortKind.DTLS) > 0 ? "listening" : "failed")
                        .end();
            }
            if (v.tacacsTlsPort() >= 0 || v.tacacsPlainPort() >= 0) { // V5d
                json.object("tacacs");
                if (v.tacacsTlsPort() >= 0) {
                    json.field("tlsPort", port(v, PortKind.TACACS_TLS));
                }
                if (v.tacacsPlainPort() >= 0) {
                    json.field("plainPort", port(v, PortKind.TACACS_PLAIN));
                }
                json.field(
                                "state",
                                port(v, PortKind.TACACS_TLS) > 0 || port(v, PortKind.TACACS_PLAIN) > 0
                                        ? "listening"
                                        : "failed")
                        .end();
            }
            if (v.tcpAuthPort() >= 0) {
                json.object("tcp")
                        .field("authPort", port(v, PortKind.TCP_AUTH))
                        .field("accountingPort", port(v, PortKind.TCP_ACCOUNTING))
                        .field("state", port(v, PortKind.TCP_AUTH) > 0 ? "listening" : "failed")
                        .end();
            }
            boolean pools = false;
            for (ConnectionPool p : ConnectionPool.values()) { // each its own (ADR 0074), default's too
                Pool pool = pool(v, p);
                if (pool != null) {
                    if (!pools) {
                        json.object("pools");
                        pools = true;
                    }
                    json.object(p.wireName)
                            .field("size", pool.size())
                            .field("open", pool.open())
                            .field("refused", pool.refused())
                            .end();
                }
            }
            if (pools) {
                json.end();
            }
            java.util.List<String> notExposed = notExposed(v);
            if (!notExposed.isEmpty()) { // V5e: listening, but not in server.exposed.ports
                json.field("notExposed", String.join(",", notExposed));
            }
            json.field("authentication", authentication(v.index()).own() ? "own" : "default")
                    .field("proxy", proxying(v.index()).settings())
                    .field("unknownNas", virtualServerStats.unknownNas(v.index()))
                    .end();
        }
        json.end();
        ConfigDatabase database = configDatabase;
        if (database != null) {
            database.writeState(json); // ADR 0074, V6a
        }
        json.object("rotations"); // NAS entries accepting their previous secret (ADR 0074, V2c)
        long nowMillis = System.currentTimeMillis();
        for (NasClient c : registry.clients()) {
            NasClient.PreviousSecret p = c.previous();
            if (p != null) {
                json.object(c.name())
                        .field(
                                "previousUntil",
                                java.time.Instant.ofEpochMilli(p.untilMillis()).toString())
                        .field("previousAccepted", p.accepted(nowMillis))
                        .field("withPrevious", p.withPrevious())
                        .field("withCurrent", p.withCurrent())
                        .end();
            }
        }
        json.end();
        return json.object("log")
                .field("dropped", NonBlockingQueueFullPolicy.dropped())
                .end()
                .finish();
    }

    /** Requests by the secret they came with, for NAS entries in a rotation only (ADR 0074, V2c). */
    private void writeRotations(PrometheusWriter w, String id) {
        boolean any = false;
        for (NasClient c : registry.clients()) {
            NasClient.PreviousSecret p = c.previous();
            if (p == null) {
                continue;
            }
            if (!any) {
                w.counter(
                        "radiusward_server_rotation_requests_total",
                        "Requests of NAS entries that accept a previous secret, by the secret they came with");
                any = true;
            }
            w.sample(p.withPrevious(), "server", id, "nas", c.name(), "secret", "previous");
            w.sample(p.withCurrent(), "server", id, "nas", c.name(), "secret", "current");
        }
    }

    /** Requests per virtual server and socket (ADR 0074), {@code default} included. */
    private void writeVirtualServers(PrometheusWriter w, String id) {
        w.counter(
                "radiusward_server_virtual_server_requests_total",
                "RADIUS packets per virtual server and socket, before they are checked");
        for (VirtualServers.VirtualServer v : virtualServers.all()) {
            w.sample(
                    virtualServerStats.accounting(v.index()),
                    "server",
                    id,
                    "virtual_server",
                    v.name(),
                    "socket",
                    "accounting");
            if (authAgent != null) {
                w.sample(
                        virtualServerStats.access(v.index()),
                        "server",
                        id,
                        "virtual_server",
                        v.name(),
                        "socket",
                        "auth");
            }
        }
        w.gauge(
                "radiusward_server_virtual_server_connection_slots",
                "Slots of each virtual server's own RadSec and TCP, DTLS and TACACS+ connection pools");
        poolSamples(w, id, Pool::size);
        w.gauge(
                "radiusward_server_virtual_server_connections",
                "Connections and DTLS associations open in each virtual server's own pools");
        poolSamples(w, id, Pool::open);
        w.counter(
                "radiusward_server_virtual_server_connections_refused_total",
                "Connections and DTLS associations refused because their virtual server's pool was full");
        poolSamples(w, id, Pool::refused);
        w.counter(
                "radiusward_server_virtual_server_unknown_nas_total",
                "Packets from addresses that are no NAS entry of the virtual server they reached");
        for (VirtualServers.VirtualServer v : virtualServers.all()) {
            w.sample(virtualServerStats.unknownNas(v.index()), "server", id, "virtual_server", v.name());
        }
    }

    private void poolSamples(PrometheusWriter w, String id, java.util.function.ToDoubleFunction<Pool> value) {
        for (VirtualServers.VirtualServer v : virtualServers.all()) {
            for (ConnectionPool p : ConnectionPool.values()) {
                Pool pool = pool(v, p);
                if (pool != null) {
                    w.sample(value.applyAsDouble(pool), "server", id, "virtual_server", v.name(), "pool", p.wireName);
                }
            }
        }
    }

    /** The NAS entries, of every virtual server. */
    NasRegistry registry() {
        return registry;
    }

    /**
     * How a virtual server decides logins (ADR 0074, V2a).
     *
     * @param own whether with authentication settings of its own (else {@code default}'s)
     * @param stores its identity stores in the order they are asked; empty without authentication
     */
    public record Authentication(boolean own, java.util.List<String> stores) {}

    /**
     * Where a virtual server's proxied realms go (ADR 0074, V2b).
     *
     * @param settings {@code own}, {@code default} or {@code none} (proxying off for it)
     * @param realms the realms it proxies, in the order they are matched
     */
    public record Proxying(String settings, java.util.List<String> realms) {}

    /** Where virtual server {@code index}'s proxied realms go. */
    public Proxying proxying(int index) {
        Proxy p = authAgent == null ? null : authAgent.proxy(index);
        Proxy defaults = authAgent == null ? null : authAgent.proxy(0);
        String settings = p == null ? "none" : index > 0 && p != defaults ? "own" : "default";
        java.util.List<String> realms = p == null
                ? java.util.List.of()
                : p.config().realms().stream().map(ProxyConfig.Realm::name).toList();
        return new Proxying(settings, realms);
    }

    /** How virtual server {@code index} decides logins. */
    public Authentication authentication(int index) {
        AccessHandler h = virtualServerHandlers != null ? virtualServerHandlers.forVirtualServer(index) : handler;
        java.util.List<String> stores = h instanceof StoreAccessHandler s
                ? java.util.List.copyOf(s.stores().order())
                : java.util.List.of();
        return new Authentication(index > 0 && h != handler, stores);
    }

    /** The virtual servers of this RADIUS server (ADR 0074), {@code default} first. */
    public VirtualServers virtualServers() {
        return virtualServers;
    }

    /** Requests per virtual server. */
    public VirtualServerStats virtualServerStats() {
        return virtualServerStats;
    }

    /** The accounting port of virtual server {@code name} actually bound; waits briefly for the bind. */
    public int accountingPort(String name) {
        awaitBound(() -> stats.bound());
        return udpAgent.localPort(virtualServers.named(name).index());
    }

    /** The authentication port of virtual server {@code name} actually bound, -1 when authentication is off. */
    public int authPort(String name) {
        if (authAgent == null) {
            return -1;
        }
        awaitBound(() -> authStats.bound());
        return authAgent.localPort(virtualServers.named(name).index());
    }

    /**
     * Virtual server {@code name}'s RadSec ({@code radsec}), DTLS ({@code dtls}) or plain TCP ({@code tcp-auth}, {@code tcp-accounting})
     * port actually bound (V5b); -1 for none.
     */
    public int streamPort(String name, String listener) {
        return port(virtualServers.named(name), PortKind.of(listener));
    }

    /**
     * The port of {@code kind} virtual server {@code v} listens on, as the caller has it (never looked up again, so a
     * reload cannot race); -1 for none, or one its agent could not bind.
     */
    int port(VirtualServers.VirtualServer v, PortKind kind) {
        if (v == null) {
            return -1;
        }
        return switch (kind) {
            case ACCOUNTING -> {
                awaitBound(() -> stats.bound());
                yield udpAgent.localPort(v.index()); // by index: v may be gone from the newest set
            }
            case AUTH -> {
                if (authAgent == null) {
                    yield -1;
                }
                awaitBound(() -> authStats.bound());
                yield authAgent.localPort(v.index());
            }
            case TACACS_TLS, TACACS_PLAIN -> { // V5d
                if (tacacsAgent == null) {
                    yield -1;
                }
                awaitBound(() -> tacacsAgent.bound() || tacacsAgent.failed());
                yield tacacsAgent.localPort(v.index(), kind == PortKind.TACACS_TLS);
            }
            case RADSEC, DTLS, TCP_AUTH, TCP_ACCOUNTING -> { // V5b, V5c
                if (radsecAgent == null) {
                    yield -1;
                }
                awaitBound(() -> radsecAgent.bound() || radsecAgent.failed());
                yield radsecAgent.localPort(v.index(), kind);
            }
        };
    }

    /**
     * Every port virtual server {@code v} listens on, as {@code port/udp} or {@code port/tcp}, with the
     * {@link PortKind} it is; {@code default}'s included.
     */
    public java.util.Map<String, PortKind> listening(VirtualServers.VirtualServer v) {
        java.util.Map<String, PortKind> ports = new java.util.LinkedHashMap<>();
        for (PortKind kind : PortKind.values()) {
            int port = port(v, kind);
            if (port > 0) {
                ports.put(port + "/" + kind.protocol, kind);
            }
        }
        return ports;
    }

    /** The ports {@code v} listens on that {@code server.exposed.ports} leaves out (V5e); none when it is not set. */
    public java.util.List<String> notExposed(VirtualServers.VirtualServer v) {
        java.util.List<String> missing = new java.util.ArrayList<>();
        VirtualServers servers = virtualServers;
        if (servers.exposed(1, false) == null) {
            return missing; // server.exposed.ports not set: nothing is said
        }
        listening(v).forEach((port, what) -> {
            String[] p = port.split("/");
            if (Boolean.FALSE.equals(servers.exposed(Integer.parseInt(p[0]), p[1].equals("tcp")))) {
                missing.add(port);
            }
        });
        return missing;
    }

    /** {@code /metrics}: every packet counter by result, pending requests, cache size, connection, JVM. */
    public String metrics() {
        String id = Integer.toString(config.serverId());
        PrometheusWriter w = new PrometheusWriter();
        w.counter("radiusward_server_packets_total", "RADIUS packets and requests by what happened to them");
        stats.counters().write(w, id);
        w.gauge("radiusward_server_pending_requests", "Requests waiting for a commit")
                .sample(stats.pending(), "server", id);
        w.gauge("radiusward_server_response_cache_entries", "Entries in the RFC 5080 response cache")
                .sample(stats.cacheSize(), "server", id);
        w.gauge("radiusward_server_cluster_connected", "1 when connected to the cluster")
                .sample(stats.connected() ? 1 : 0, "server", id);
        if (authAgent != null) {
            w.counter("radiusward_server_access_requests_total", "Access-Requests by what happened to them");
            authStats.counters().write(w, id);
            w.counter("radiusward_server_access_rejects_total", "Access-Rejects by the cause the handler recorded");
            authStats.rejectsByCause().forEach((cause, n) -> w.sample(n, "server", id, "cause", cause));
            w.gauge("radiusward_server_access_in_flight", "Access-Requests handed to the workers, not answered yet")
                    .sample(authStats.inFlight(), "server", id);
            w.gauge("radiusward_server_access_reply_cache_entries", "Replies kept for retransmissions")
                    .sample(authStats.cached(), "server", id);
            if (handler != null) {
                handler.writeMetrics(w, id);
            }
            if (reservations != null) {
                reservations.writeMetrics(w, id);
            }
        }
        writeCertificateExpiry(w, id);
        writeVirtualServers(w, id);
        writeRotations(w, id);
        if (radsecAgent != null) {
            radsecAgent.writeMetrics(w, id);
        }
        if (tacacsAgent != null) {
            tacacsAgent.writeMetrics(w, id);
        }
        if (dynamicAuthorization != null) {
            dynamicAuthorization.writeMetrics(w, id);
            coaService.writeMetrics(w, id);
        }
        if (sweep != null) {
            sweep.writeMetrics(w, id);
        }
        if (coaRelay != null) {
            coaRelay.writeMetrics(w, id);
        }
        if (dynamicClients != null) {
            dynamicClients.writeMetrics(w, id);
        }
        if (handler instanceof StoreAccessHandler stores && stores.innerProxy() != null) {
            stores.innerProxy().writeMetrics(w, id);
        }
        if (authAgent != null) {
            for (Proxy p : authAgent.proxies()) { // home server names are unique across virtual servers
                p.writeMetrics(w, id);
            }
        }
        if (authLog != null) {
            authLog.writeMetrics(w, id);
        }
        w.counter("radiusward_log_messages_dropped_total", "Log messages dropped because the logging ring was full")
                .sample(NonBlockingQueueFullPolicy.dropped());
        JvmMetrics.write(w);
        return w.finish();
    }

    /** When the server certificates of EAP and RadSec/DTLS expire, so an alert fires before they do. */
    private void writeCertificateExpiry(PrometheusWriter w, String id) {
        java.util.TreeMap<String, TlsCredentials> credentials = new java.util.TreeMap<>();
        if (handler instanceof StoreAccessHandler stores && stores.eapTls() != null) {
            credentials.put("eap", stores.eapTls());
        }
        if (virtualServerHandlers != null) { // a virtual server's own EAP certificate (ADR 0074, V2a)
            for (VirtualServers.VirtualServer v : virtualServers.all()) {
                AccessHandler h = virtualServerHandlers.forVirtualServer(v.index());
                if (v.index() > 0 && h != handler && h instanceof StoreAccessHandler own && own.eapTls() != null) {
                    credentials.put("eap:" + v.name(), own.eapTls());
                }
            }
        }
        if (radsecAgent != null && radsecAgent.credentials() != null) {
            credentials.put("radsec", radsecAgent.credentials());
        }
        if (tacacsAgent != null && tacacsAgent.credentials() != null) {
            credentials.put("tacacs", tacacsAgent.credentials());
        }
        if (credentials.isEmpty()) {
            return;
        }
        w.gauge(
                "radiusward_tls_certificate_expiry_timestamp_seconds",
                "When the server certificate in use expires (Unix time), by what it serves");
        credentials.forEach((use, c) -> w.sample(c.notAfterMillis() / 1000.0, "server", id, "use", use));
    }

    @Override
    public void close() {
        if (authLog != null) {
            authLog.close();
        }
        if (coaApi != null) {
            coaApi.close();
        }
        if (sweep != null) {
            sweep.stop();
        }
        if (coaRelay != null) {
            coaRelay.close();
        }
        if (dynamicClients != null) {
            dynamicClients.close();
        }
        CloseHelper.closeAll(runners);
        if (handler instanceof AutoCloseable closeable) {
            CloseHelper.quietClose(closeable); // identity stores: connections, files
        }
        if (virtualServerHandlers != null) {
            CloseHelper.quietClose(virtualServerHandlers); // the virtual servers' own stores
        }
        CloseHelper.close(driver);
        LOG.info("RADIUS server {} stopped", config.serverId());
    }
}

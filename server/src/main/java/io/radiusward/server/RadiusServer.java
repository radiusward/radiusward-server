/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.aeron.driver.MediaDriver;
import io.radiusward.common.management.Health;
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
    /** The virtual servers' ports and pools across the agents. */
    private final ServerPorts ports;

    private final DynamicAuthorization dynamicAuthorization;
    private final CoaService coaService;
    /** Questions to the cluster (CoA's sessions, the sinks' state); {@code null} only in some tests. */
    private final ClusterQueries queries;

    ClusterQueries queries() {
        return queries;
    }

    /** The sinks' state as the cluster keeps it ({@code GET /sinks}); for tools and tests. */
    public ClusterQueries.Sinks sinks(java.time.Duration timeout) throws java.util.concurrent.TimeoutException {
        return queries.sinks(timeout);
    }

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
    /** Builds a reload's parts and puts them in use, or closes them again (ADR 0054). */
    private final ServerReload reloads;
    /** {@code /state}, {@code /metrics}, health and the port state rows. */
    private final ServerState state;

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
            VirtualServerDirectory directory,
            ClusterQueries queries) {}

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
        this.ports = new ServerPorts(
                p.udpAgent(), p.authAgent(), p.radsecAgent(), p.tacacsAgent(), p.stats(), p.authStats());
        this.workers = java.util.List.copyOf(p.workers());
        this.registry = p.registry();
        this.dictionary = p.dictionary();
        this.dynamicClients = p.dynamicClients();
        this.dynamicAuthorization = p.dynamicAuthorization();
        this.coaService = p.coaService();
        this.queries = p.queries();
        this.sweep = p.sweep();
        this.coaApi = p.coaApi();
        this.coaRelay = p.coaRelay();
        this.virtualServers = p.virtualServers();
        this.virtualServerStats = p.virtualServerStats();
        this.virtualServerHandlers = p.virtualServerHandlers();
        this.ownHandlers = p.ownHandlers();
        this.directory = p.directory();
        this.reloads = new ServerReload(
                directory,
                registry,
                handler,
                virtualServerHandlers,
                authAgent,
                udpAgent,
                radsecAgent,
                tacacsAgent,
                dictionary,
                workers.size(),
                coaRelay);
        this.state = new ServerState(this, p);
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
        server.running = config;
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
        server.restartOnly = RestartOnly.of(config); // what a reload may not change
        server.reloads.proxiesStartedWith(config); // what a reload compares proxy settings with (ADR 0078)
        return server;
    }

    /**
     * A store the users API reaches (ADR 0083): its id (default's by its name, a virtual server's own as {@code
     * <virtual server>:<name>}), its name, the store when it is writable, the store when it can be searched (a
     * directory, read-only), the virtual servers that ask it, and for a directory the writable store asked before it on
     * every one of them ({@code blockIn}: where a user can be refused here while the directory still lets it in), or
     * {@code null}.
     */
    public record UserStore(
            String id,
            String name,
            io.radiusward.auth.EditableStore store,
            io.radiusward.auth.SearchableStore directory,
            java.util.List<String> virtualServers,
            String blockIn) {}

    /** The writable and the searchable stores of every virtual server, each once, in the order they come. */
    public java.util.List<UserStore> userStores() {
        java.util.Map<String, UserStore> out = new java.util.LinkedHashMap<>();
        java.util.Map<String, java.util.Set<String>> before =
                new java.util.HashMap<>(); // directory → writable before it
        for (VirtualServers.VirtualServer v : virtualServers.all()) {
            AccessHandler h = handlerOf(v.index());
            if (!(h instanceof StoreAccessHandler s)) {
                continue;
            }
            boolean own = v.index() > 0 && h != handler;
            java.util.List<String> writableSoFar = new java.util.ArrayList<>();
            for (String name : s.stores().order()) {
                Object store = s.stores().stores().get(name);
                String id = own ? v.name() + ":" + name : name;
                io.radiusward.auth.EditableStore e = store instanceof io.radiusward.auth.EditableStore x ? x : null;
                io.radiusward.auth.SearchableStore d = store instanceof io.radiusward.auth.SearchableStore x ? x : null;
                if (e == null && d == null) {
                    continue;
                }
                UserStore was = out.get(id);
                java.util.List<String> vs =
                        new java.util.ArrayList<>(was == null ? java.util.List.<String>of() : was.virtualServers());
                vs.add(v.name());
                out.put(id, new UserStore(id, name, e, d, java.util.List.copyOf(vs), null));
                if (d != null && e == null) {
                    java.util.Set<String> here = new java.util.LinkedHashSet<>(writableSoFar);
                    before.merge(id, here, (x, y) -> {
                        x.retainAll(y);
                        return x;
                    });
                }
                if (e != null) {
                    writableSoFar.add(id);
                }
            }
        }
        java.util.List<UserStore> list = new java.util.ArrayList<>();
        for (UserStore u : out.values()) {
            java.util.Set<String> w = before.get(u.id());
            list.add(
                    w == null || w.isEmpty()
                            ? u
                            : new UserStore(
                                    u.id(),
                                    u.name(),
                                    u.store(),
                                    u.directory(),
                                    u.virtualServers(),
                                    w.iterator().next()));
        }
        return java.util.List.copyOf(list);
    }

    /** The dictionary the server encodes with: the users API checks reply items' names against it. */
    io.radiusward.radius.dictionary.Dictionary dictionary() {
        return dictionary;
    }

    /** Virtual server {@code index}'s access handler; for tests. */
    AccessHandler handlerOf(int index) {
        return virtualServerHandlers == null ? handler : virtualServerHandlers.forVirtualServer(index);
    }

    /** Drains the home servers named and resumes the others (ADR 0079); without proxying, nothing. */
    void drained(java.util.Set<String> homes) {
        if (authAgent != null) {
            authAgent.drained(homes);
        }
    }

    /** Every home server of every proxy now, by name: what may be drained. */
    java.util.Set<String> homeServers() {
        java.util.Set<String> out = new java.util.TreeSet<>();
        if (authAgent != null) {
            for (Proxy p : authAgent.proxies()) {
                for (HomeState h : p.homes()) {
                    if (!h.config.name().startsWith("discovered:")) {
                        out.add(h.config.name());
                    }
                }
            }
        }
        return out;
    }

    /** {@code default}'s access handler; {@code null} without authentication. For tests. */
    AccessHandler handler() {
        return handler;
    }

    /** The authentication agent; {@code null} without authentication. For tests. */
    AuthAgent authAgent() {
        return authAgent;
    }

    /** The settings read at start only, which a reload may not change; {@code null} for a server built in a test. */
    private volatile RestartOnly restartOnly;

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
    static void awaitBound(java.util.function.BooleanSupplier bound) {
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
        if (authLog != null && authLog.keepsTraces()) { // kept where the console reads them (ADR 0052, amended)
            tracer.store(authLog::trace);
        }
        for (AccessWorker worker : workers) {
            worker.tracer(tracer);
        }
        if (tacacsAgent != null && tacacsAgent.authorizations() != null) { // none without tacacs.rules
            tacacsAgent.authorizations().tracer(tracer); // TACACS+ authorizations traced too
        }
        ApiTokens tokens = ApiTokens.of("trace.api.token", raw.string("trace.api.token", ""), this::virtualServers);
        return tokens.any() ? tracer.api(tokens) : null; // or a virtual server's own token (ADR 0074, V4c)
    }

    /**
     * What a reload of {@code raw} refuses before it changes anything: virtual servers and ports that change with a
     * restart only (ADR 0074), and a virtual server's own identity stores that do not open (a users file that cannot
     * be read, a directory URL that is wrong): built and closed again, nothing kept. The write API checks a change with
     * it first (V6c), so such a change is refused instead of stored and not applied.
     */
    public synchronized void checkReload(io.radiusward.common.config.Config raw) {
        VirtualServers next = reloads.check(raw, virtualServers, restartOnly);
        ServerReload.poolsValid(raw, next); // a pool that does not parse or clashes: refused, not stored (ADR 0079)
        reloads.proxiesValid(raw, next); // proxy settings that would not build: the same (ADR 0078)
        reloads.ownStoresOpen(raw, next);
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
        try (ServerReload.Plan plan = reloads.prepare(raw, virtualServers, restartOnly)) {
            String summary = plan.commit(tracer, retireGrace);
            this.virtualServers = plan.next();
            this.running = raw;
            configReloads.incrementAndGet();
            return summary;
        } catch (RuntimeException e) {
            configReloadFailures.incrementAndGet();
            throw e;
        }
    }

    private final java.util.concurrent.atomic.AtomicLong configReloads = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong configReloadFailures =
            new java.util.concurrent.atomic.AtomicLong();

    /** Reloads of the configuration applied, and refused (the running one kept), since start. */
    long configReloads(boolean applied) {
        return applied ? configReloads.get() : configReloadFailures.get();
    }

    /** Virtual server {@code v}'s pool {@code pool}; {@code null} when it has none (no such listener). */
    ServerPorts.Pool pool(VirtualServers.VirtualServer v, ConnectionPool pool) {
        return ports.pool(v, pool);
    }

    private volatile ConfigDatabase configDatabase;

    /** The settings it runs: the file's and the database's rows, as last started or reloaded; {@code null} if built otherwise. */
    private volatile io.radiusward.common.config.Config running;

    /** The settings it runs now (ADR 0075: the NAS entries API lists the file's entries from them). */
    io.radiusward.common.config.Config running() {
        return running;
    }

    /** The configuration database whose rows this server applies (ADR 0074, V6a); for {@code /state} and sources. */
    void configDatabase(ConfigDatabase database) {
        this.configDatabase = database;
    }

    /** Where virtual server {@code name} is defined: {@code file} ({@code default} too) or {@code database}. */
    /** Whether {@code name} is a virtual server of the file now: what its own API token, a file setting, stands for. */
    boolean ofTheFile(String name) {
        return virtualServers.named(name) != null && source(name).equals("file");
    }

    public String source(String name) {
        ConfigDatabase database = configDatabase;
        return database != null && database.names().contains(name) ? "database" : "file";
    }

    /** The configuration database this server applies, {@code null} without one (for the write API, V6c). */
    ConfigDatabase configDatabase() {
        return configDatabase;
    }

    /** How long a removed virtual server's own handler stays open for requests already with the workers. */
    private volatile java.time.Duration retireGrace = java.time.Duration.ofSeconds(30);

    /** The handlers by virtual server index; for tests. */
    VirtualServerHandlers virtualServerHandlers() {
        return virtualServerHandlers;
    }

    /** For tests: a shorter grace than 30 s before a removed virtual server's own handler closes. */
    void retireGrace(java.time.Duration grace) {
        this.retireGrace = grace;
    }

    /** Closes {@code port} of virtual server {@code name} if it is one it moved away from; else says why not. */
    public ServerPorts.PortClose closeDrainingPort(String name, int port) {
        return ports.closeDraining(virtualServers.named(name), port);
    }

    /**
     * Closes the port {@code port} virtual server {@code name} moved away from (V5a), wherever it drains: the UDP
     * sockets, and a stream listener with the connections it accepted (V5); {@code false} for an unknown virtual
     * server.
     */
    public boolean closePort(String name, int port) {
        return ports.close(virtualServers.named(name), port);
    }

    /** The RadSec, TCP, DTLS and TACACS+ listeners of the virtual servers and their states (V5). */
    java.util.List<Listeners.Port> streamPorts() {
        return ports.streams();
    }

    /** Every port of every virtual server: UDP accounting and authentication sockets, then the stream listeners. */
    java.util.List<ServerPorts.PortReport> portReports() {
        return ports.reports();
    }

    /** Every UDP socket of the virtual servers and its state: {@code auth} or accounting. */
    public java.util.List<VirtualServerSockets.Port> ports(String socket) {
        return ports.udp(socket);
    }

    /** The CoA HTTP API for the management server ({@code /coa/}), {@code null} without {@code coa.api.token}. */
    public com.sun.net.httpserver.HttpHandler coaApi() {
        return coaApi;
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
    public record Authentication(
            boolean own,
            java.util.List<String> stores,
            java.util.List<Store> storeDetails,
            Eap eap,
            String totpMode, // empty, with totpDigits 0 and rejectDelayMillis -1, when the settings are not known
            int totpDigits,
            long rejectDelayMillis,
            java.util.List<String> pools,
            java.util.List<String> counters,
            boolean rules,
            String timeZone) {

        /** No authentication on this RADIUS server ({@code server.auth.enabled} off). */
        static final Authentication NONE = new Authentication(
                false,
                java.util.List.of(),
                java.util.List.of(),
                null,
                "",
                0,
                0,
                java.util.List.of(),
                java.util.List.of(),
                false,
                "");

        /**
         * One identity store, in the order they are asked.
         *
         * @param chap and {@code mschap}: whether it answers CHAP and MS-CHAP logins ({@code auth.store.<name>.chap},
         *     {@code .mschap}); PAP it always does
         * @param verifier the credential verifier for its users without a password of their own, or {@code null}
         * @param path a users file's path ({@code auth.store.<name>.path}), where its users are added; empty for
         *     another type or when not known
         */
        public record Store(String name, String type, boolean chap, boolean mschap, String verifier, String path) {}

        /**
         * EAP as offered: its methods in order of preference, and for the TLS-based ones the certificate presented
         * and the CAs a client certificate must be signed by (RFC 2253 subjects, as last loaded).
         */
        /**
         * EAP as offered: methods, the server certificate's subject and the trusted CAs; the methods PEAP and TTLS
         * offer inside their tunnel and the TLS versions, as configured (empty when not known).
         */
        public record Eap(
                java.util.List<String> methods,
                String certificate,
                java.util.List<String> trustedCas,
                java.util.List<String> peapInner,
                java.util.List<String> ttlsInner,
                java.util.List<String> tlsVersions) {

            public Eap(java.util.List<String> methods, String certificate, java.util.List<String> trustedCas) {
                this(methods, certificate, trustedCas, java.util.List.of(), java.util.List.of(), java.util.List.of());
            }
        }
    }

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

    /** The values of a list setting, trimmed and without empty ones. */
    private static java.util.List<String> trimmed(java.util.List<String> values) {
        return values.stream().map(String::trim).filter(v -> !v.isEmpty()).toList();
    }

    /** How virtual server {@code index} decides logins. */
    public Authentication authentication(int index) {
        AccessHandler h = virtualServerHandlers != null ? virtualServerHandlers.forVirtualServer(index) : handler;
        if (!(h instanceof StoreAccessHandler s)) {
            return Authentication.NONE;
        }
        boolean own = index > 0 && h != handler;
        // what it decides with: the stores and EAP as built, the rest from the configuration applied last, as this
        // virtual server reads it (its own auth.* or default's)
        AuthStores stores = s.stores();
        VirtualServers.VirtualServer v = virtualServers.byIndex(index);
        // null: started from a builder without its configuration (tests); then only what the handler knows
        io.radiusward.common.config.Config view =
                running == null ? null : v == null ? running : VirtualServerAuth.of(running, v.name());
        java.util.List<Authentication.Store> details = new java.util.ArrayList<>();
        for (String name : stores.order()) {
            details.add(new Authentication.Store(
                    name,
                    view == null ? "" : view.string("auth.store." + name + ".type", ""),
                    Boolean.TRUE.equals(stores.chap().get(name)),
                    Boolean.TRUE.equals(stores.mschap().get(name)),
                    stores.storeVerifiers().get(name),
                    view == null ? "" : view.string("auth.store." + name + ".path", "")));
        }
        EapConfig eap = stores.eap();
        Authentication.Eap eapReport = eap == null
                ? null
                : new Authentication.Eap(
                        java.util.List.copyOf(eap.methods()),
                        eap.tls() == null ? "" : eap.tls().context().subject(),
                        eap.tls() == null
                                ? java.util.List.of()
                                : eap.tls().context().trustedCas(),
                        view == null || !eap.methods().contains("peap")
                                ? java.util.List.of()
                                : trimmed(view.list("auth.eap.peap.inner", java.util.List.of("mschapv2"))),
                        view == null || !eap.methods().contains("ttls")
                                ? java.util.List.of()
                                : trimmed(
                                        view.list("auth.eap.ttls.inner", java.util.List.of("mschapv2", "gtc", "md5"))),
                        eap.tls() == null
                                ? java.util.List.of()
                                : java.util.List.copyOf(eap.tls().versions()));
        if (view == null) {
            return new Authentication(
                    own,
                    java.util.List.copyOf(stores.order()),
                    java.util.List.copyOf(details),
                    eapReport,
                    "",
                    0,
                    -1,
                    java.util.List.of(),
                    java.util.List.of(),
                    false,
                    "");
        }
        Totp totp = Totp.from(view);
        return new Authentication(
                own,
                java.util.List.copyOf(stores.order()),
                java.util.List.copyOf(details),
                eapReport,
                totp.append() ? "append" : "challenge",
                totp.digits(),
                rejectDelay(view).toMillis(),
                view.list("auth.pools", java.util.List.of()),
                view.list("auth.counters", java.util.List.of()),
                !view.string("auth.rules", "").isBlank(),
                view.string("auth.time.zone", ""));
    }

    /**
     * Whether identity store {@code name} with {@code settings} opens and answers ({@link StoreCheck}); {@code null}
     * when this server does no authentication.
     */
    public StoreCheck.Result checkStore(String name, java.util.Map<String, String> settings) {
        if (!(handler instanceof StoreAccessHandler defaults)) {
            return null;
        }
        return StoreCheck.of(name, settings, dictionary, defaults.stores().plugins());
    }

    /**
     * How virtual server {@code name} would decide a PAP login of {@code user} ({@link LoginTest}): from NAS entry
     * {@code nas} of it, or a stand-in with default settings when {@code null}. {@code null} when this server does no
     * authentication; throws {@link IllegalArgumentException} for a NAS entry it does not have.
     */
    public LoginTest.Result testLogin(
            String name, String nas, String user, String password, java.util.Map<String, String> attributes) {
        VirtualServers.VirtualServer v = virtualServers.named(name);
        if (v == null || !(handler instanceof StoreAccessHandler)) {
            return null;
        }
        AccessHandler h = virtualServerHandlers != null ? virtualServerHandlers.forVirtualServer(v.index()) : handler;
        NasClient entry = null;
        if (nas != null && !nas.isBlank()) {
            for (NasClient c : registry.clients()) {
                if (c.name().equals(nas) && registry.virtualServerOf(c) == v.index()) {
                    entry = c;
                }
            }
            if (entry == null) {
                throw new IllegalArgumentException("no NAS entry " + nas + " in virtual server " + name);
            }
        } else {
            entry = NasClient.builder("login-test", 0).build(); // default settings, no vendor's
        }
        return LoginTest.run(
                h, dictionary, entry, v, directory.table().entry(v.index()).salt(), user, password, attributes);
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
        return ports.port(v, kind);
    }

    /**
     * The subjects of the CAs a device's certificate must chain to on {@code v}'s {@code kind} listener (RadSec, DTLS,
     * TACACS+ over TLS): its own certificate's or default's; empty for any other, or before the listener loaded them.
     */
    java.util.List<String> trustedCas(VirtualServers.VirtualServer v, PortKind kind) {
        StreamAgentCore agent = switch (kind) {
            case RADSEC, DTLS -> radsecAgent;
            case TACACS_TLS -> tacacsAgent;
            default -> null;
        };
        TlsCredentials credentials = agent == null ? null : agent.credentialsOf(v.index());
        return credentials == null ? java.util.List.of() : credentials.trustedCas();
    }

    /**
     * Every port virtual server {@code v} listens on, as {@code port/udp} or {@code port/tcp}, with the
     * {@link PortKind} it is; {@code default}'s included.
     */
    public java.util.Map<String, PortKind> listening(VirtualServers.VirtualServer v) {
        return ports.listening(v);
    }

    /** The ports {@code v} listens on that {@code server.exposed.ports} leaves out (V5e); none when it is not set. */
    public java.util.List<String> notExposed(VirtualServers.VirtualServer v) {
        return ports.notExposed(v, virtualServers);
    }

    /** Liveness: every agent running. */
    public Health health() {
        return state.health();
    }

    /** Ready when the UDP socket is bound and the cluster session is up. */
    public Health ready() {
        return state.ready();
    }

    /** {@code /state}. */
    public String stateJson() {
        return state.stateJson();
    }

    /** {@code /metrics}: every packet counter by result, pending requests, cache size, connection, JVM. */
    public String metrics() {
        return state.metrics();
    }

    private final LoadedReport loaded = new LoadedReport();

    /** What this server has loaded (ADR 0080): its TACACS+ rules file and NAS entries, as JSON by what. */
    java.util.SortedMap<String, String> loadedReports() {
        return loaded.of(running(), tacacsRulesStatus(), System.currentTimeMillis());
    }

    /**
     * This server's TACACS+ rules file as loaded; {@code null} without command authorization. The file is checked for
     * a change first (at most every {@code tacacs.rules.reload.interval}, as a request would), so a server without
     * TACACS+ traffic reports the file as it is, not as the last request found it.
     */
    TacacsRulesFile.Status tacacsRulesStatus() {
        if (tacacsAgent == null
                || tacacsAgent.authorizations() == null
                || tacacsAgent.authorizations().rules() == null) {
            return null;
        }
        TacacsRulesFile rules = tacacsAgent.authorizations().rules();
        rules.current();
        return rules.status();
    }

    /** TACACS+ command authorization: its rules file and how groups are looked up; {@code null} without it. */
    /** The per-request traces (ADR 0052) since {@link #trace}; {@code null} before (for tests). */
    Tracer tracer() {
        return tracer;
    }

    TacacsAuthorizations tacacsAuthorizations() {
        return tacacsAgent == null ? null : tacacsAgent.authorizations();
    }

    /** What each proxy of this server does (S13), as JSON by the first virtual server that uses it. */
    java.util.SortedMap<String, String> proxyReports() {
        return ProxyReport.of(authAgent, virtualServers.all());
    }

    /** Every TLS context this server serves, by use ({@code radsec:lounge}, ...): what each loaded (ADR 0076, C3). */
    java.util.SortedMap<String, TlsCredentials> tlsInUse() {
        return state.credentials();
    }

    /** Every port of every virtual server as this server has it now, for {@code server_port_state} (V6d). */
    java.util.List<PortStateRow> portRows() {
        return state.portRows();
    }

    /** Whether it reports not ready while still answering, before it closes. */
    boolean draining() {
        return draining;
    }

    /** The authentication log, {@code null} without one. */
    AuthLog authLog() {
        return authLog;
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

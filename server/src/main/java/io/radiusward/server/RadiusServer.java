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
                workers.size());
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
        return server;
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
        ApiTokens tokens = ApiTokens.of("trace.api.token", raw.string("trace.api.token", ""), virtualServers)
                .validWhile(this::ofTheFile);
        return tokens.any() ? tracer.api(tokens) : null; // or a virtual server's own token (ADR 0074, V4c)
    }

    /**
     * What a reload of {@code raw} refuses before it changes anything: virtual servers and ports that change with a
     * restart only (ADR 0074). Nothing is opened or kept; the write API checks a change with it first (V6c).
     */
    public synchronized void checkReload(io.radiusward.common.config.Config raw) {
        reloads.check(raw, virtualServers, restartOnly);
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

    private volatile ConfigDatabase configDatabase;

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

    /**
     * Closes the port {@code port} virtual server {@code name} moved away from (V5a), wherever it drains: the UDP
     * sockets, and a stream listener with the connections it accepted (V5); {@code false} for an unknown virtual
     * server.
     */
    /** What asking to close a port of a virtual server found. */
    enum PortClose {
        /** It drains: closed when the agents next work, with what it accepted. */
        CLOSING,
        NO_SUCH_VIRTUAL_SERVER,
        /** {@code default}'s ports change with a restart. */
        DEFAULT,
        /** The virtual server listens there now: moving it away comes first. */
        LISTENING,
        /** Not a port of the virtual server. */
        NO_SUCH_PORT
    }

    /** Closes {@code port} of virtual server {@code name} if it is one it moved away from; else says why not. */
    public PortClose closeDrainingPort(String name, int port) {
        VirtualServers.VirtualServer v = virtualServers.named(name);
        if (v == null) {
            return PortClose.NO_SUCH_VIRTUAL_SERVER;
        }
        if (v.index() == 0) {
            return PortClose.DEFAULT;
        }
        boolean draining = false;
        boolean listening = false;
        for (PortReport p : portReports()) {
            if (p.virtualServer() == v.index() && p.port() == port) {
                draining |= p.state() == PortState.DRAINING;
                listening |= p.state() == PortState.LISTENING;
            }
        }
        if (draining) {
            closePort(name, port);
            return PortClose.CLOSING;
        }
        return listening ? PortClose.LISTENING : PortClose.NO_SUCH_PORT;
    }

    public boolean closePort(String name, int port) {
        VirtualServers.VirtualServer v = virtualServers.named(name);
        if (v == null || v.index() == 0) {
            return false;
        }
        udpAgent.closePort(v.index(), port);
        if (authAgent != null) {
            authAgent.closePort(v.index(), port);
        }
        if (radsecAgent != null) {
            radsecAgent.closePort(v.index(), port);
        }
        if (tacacsAgent != null) {
            tacacsAgent.closePort(v.index(), port);
        }
        return true;
    }

    /** The RadSec, TCP, DTLS and TACACS+ listeners of the virtual servers and their states (V5). */
    java.util.List<Listeners.Port> streamPorts() {
        java.util.List<Listeners.Port> all = new java.util.ArrayList<>();
        if (radsecAgent != null) {
            all.addAll(radsecAgent.ports());
        }
        if (tacacsAgent != null) {
            all.addAll(tacacsAgent.ports());
        }
        return all;
    }

    /** Every socket of the virtual servers and its state: accounting, then authentication. */
    /** A port's state, UDP or stream alike. */
    enum PortState {
        LISTENING,
        /** Moved away from: still answers until closed. */
        DRAINING,
        /** Could not be bound: tried again, the reason in {@code error}. */
        FAILED
    }

    /**
     * One port of a virtual server, UDP socket or stream listener, as {@code /state} and the API report it.
     *
     * @param port as bound, or as configured when it failed
     * @param requests datagrams received on it (UDP only)
     * @param connections its connections open (TCP-based only)
     */
    record PortReport(
            int virtualServer,
            PortKind kind,
            String host,
            int port,
            PortState state,
            String error,
            long requests,
            int connections) {}

    /** Every port of every virtual server: UDP accounting and authentication sockets, then the stream listeners. */
    java.util.List<PortReport> portReports() {
        java.util.List<PortReport> out = new java.util.ArrayList<>();
        udp(out, PortKind.ACCOUNTING, udpAgent.ports());
        if (authAgent != null) {
            udp(out, PortKind.AUTH, authAgent.ports());
        }
        for (Listeners.Port p : streamPorts()) {
            out.add(new PortReport(
                    p.virtualServer(),
                    p.kind(),
                    p.host(),
                    p.port(),
                    PortState.valueOf(p.state().name()),
                    p.error(),
                    0,
                    p.connections()));
        }
        return out;
    }

    private static void udp(
            java.util.List<PortReport> out, PortKind kind, java.util.List<VirtualServerSockets.Port> ports) {
        for (VirtualServerSockets.Port p : ports) {
            out.add(new PortReport(
                    p.virtualServer(),
                    kind,
                    p.host(),
                    p.port(),
                    PortState.valueOf(p.state().name()),
                    p.error(),
                    p.requests(),
                    0));
        }
    }

    public java.util.List<VirtualServerSockets.Port> ports(String socket) {
        return socket.equals("auth") ? (authAgent == null ? java.util.List.of() : authAgent.ports()) : udpAgent.ports();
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

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.aeron.cluster.client.AeronCluster;
import io.aeron.driver.MediaDriver;
import io.aeron.driver.ThreadingMode;
import io.radiusward.common.ClusterPorts;
import io.radiusward.common.Profile;
import io.radiusward.radius.codec.VendorFormats;
import io.radiusward.radius.dictionary.Dictionary;
import io.radiusward.radius.dictionary.DictionaryLoader;
import io.radiusward.radius.dictionary.ParseMode;
import java.time.Duration;
import org.agrona.BufferUtil;
import org.agrona.concurrent.AgentRunner;
import org.agrona.concurrent.CompositeAgent;
import org.agrona.concurrent.UnsafeBuffer;
import org.agrona.concurrent.ringbuffer.OneToOneRingBuffer;
import org.agrona.concurrent.ringbuffer.RingBufferDescriptor;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * How a RADIUS server is put together and started: the dictionary, the embedded media driver, the rings to the cluster
 * client, the UDP, authentication, RadSec/DTLS and CoA agents with their threads (one each, or one composite), the
 * access workers, and the CoA service, sweep, API and relay. Each part is registered with a {@link Rollback} the
 * moment it is opened or started, so a failure at any step stops and closes everything before it, newest first: the
 * CoA parts, the threads, the media driver and the identity stores, a virtual server's own included.
 */
final class ServerAssembly {

    private static final Logger LOG = LogManager.getLogger(RadiusServer.class);
    private static final int RING_CAPACITY = 1 << 22; // 4 MiB each way

    private ServerAssembly() {}

    /** Loads the dictionary, starts the media driver, builds the agents and workers, starts them, and the CoA parts. */
    static RadiusServer start(
            ServerConfig config,
            NasRegistry registry,
            AuthConfig auth,
            java.util.function.Function<Dictionary, AccessHandler> handlerFactory,
            RadsecConfig radsec,
            CoaConfig coa,
            ProxyConfig proxy,
            TacacsConfig tacacs,
            VirtualServers virtualServers,
            java.util.function.BiFunction<Dictionary, VirtualServers.VirtualServer, AccessHandler> ownHandlers,
            ProxyConfig[] ownProxies) {
        if (registry.virtualServers() != virtualServers.size()) {
            throw new IllegalArgumentException("the NAS registry has " + registry.virtualServers()
                    + " virtual servers, the configuration " + virtualServers.size()
                    + ": make both from the same configuration");
        }
        if (proxy.enabled() && !auth.enabled()) {
            throw new IllegalArgumentException("proxy.enabled needs server.auth.enabled");
        }
        if (proxy.coaRelay() && !coa.enabled()) {
            throw new IllegalArgumentException("home.<id>.coa needs coa.enabled: the relay finds sessions and"
                    + " sends to the NAS like the RADIUS server's own CoA");
        }
        try (Rollback started = new Rollback()) { // closed again if the start fails at any step: nothing left open
            RadiusServer server = start(
                    started,
                    config,
                    registry,
                    auth,
                    handlerFactory,
                    radsec,
                    coa,
                    proxy,
                    tacacs,
                    virtualServers,
                    ownHandlers,
                    ownProxies);
            started.keep();
            return server;
        }
    }

    /** As above, each part registered with {@code started} the moment it is opened or started. */
    private static RadiusServer start(
            Rollback started,
            ServerConfig config,
            NasRegistry registry,
            AuthConfig auth,
            java.util.function.Function<Dictionary, AccessHandler> handlerFactory,
            RadsecConfig radsec,
            CoaConfig coa,
            ProxyConfig proxy,
            TacacsConfig tacacs,
            VirtualServers virtualServers,
            java.util.function.BiFunction<Dictionary, VirtualServers.VirtualServer, AccessHandler> ownHandlers,
            ProxyConfig[] ownProxies) {
        return new Start(
                        started,
                        config,
                        registry,
                        auth,
                        handlerFactory,
                        radsec,
                        coa,
                        proxy,
                        tacacs,
                        virtualServers,
                        ownHandlers,
                        ownProxies)
                .run();
    }

    /**
     * One start: what the configuration gives, and the parts as they are made, each step in a method of its own. The
     * steps run in the order of {@link #run}; a later one uses what the earlier ones left in the fields.
     */
    private static final class Start {
        private final Rollback started;
        private final ServerConfig config;
        private final NasRegistry registry;
        private final AuthConfig auth;
        private final java.util.function.Function<Dictionary, AccessHandler> handlerFactory;
        private final RadsecConfig radsec;
        private final CoaConfig coa;
        private final ProxyConfig proxy;
        private final TacacsConfig tacacs;
        private final VirtualServers virtualServers;
        private final java.util.function.BiFunction<Dictionary, VirtualServers.VirtualServer, AccessHandler>
                ownHandlers;
        private final ProxyConfig[] ownProxies;

        private Dictionary dictionary;
        private AccessHandler handler;
        private VirtualServerHandlers byVirtualServer;
        private MediaDriver driver;
        private final java.util.concurrent.atomic.AtomicReference<CoaService> coaHolder =
                new java.util.concurrent.atomic.AtomicReference<>();
        private final ServerStats stats = new ServerStats();
        private final OneToOneRingBuffer toCluster = ring();
        private final OneToOneRingBuffer fromCluster = ring();
        private RadsecLink link;
        private UdpAgent udp;
        private final VirtualServerStats virtualServerStats =
                new VirtualServerStats(VirtualServers.MAX); // grows with reloads
        private VirtualServerDirectory directory;
        private ClusterReservations reservations;
        private ClusterClientAgent client;
        private final AuthStats authStats = new AuthStats();
        private AuthAgent authAgent;
        private final java.util.List<AgentRunner> runnerList = new java.util.ArrayList<>();
        private final java.util.List<org.agrona.concurrent.Agent> socketAgents = new java.util.ArrayList<>();
        private final java.util.List<AccessWorker> workers = new java.util.ArrayList<>();
        private RadsecAgent radsecAgent;
        private TacacsAgent tacacsAgent;
        private ClusterQueries queries;
        private DynamicAuthorization dynamic;
        private CoaService coaService;
        private StoreSweep sweep;
        private CoaApi coaApi;
        private ApiTokens coaTokens;
        /** The server once built: its virtual servers, as reloads replace them. */
        private volatile RadiusServer built;

        private CoaRelay coaRelay;

        Start(
                Rollback started,
                ServerConfig config,
                NasRegistry registry,
                AuthConfig auth,
                java.util.function.Function<Dictionary, AccessHandler> handlerFactory,
                RadsecConfig radsec,
                CoaConfig coa,
                ProxyConfig proxy,
                TacacsConfig tacacs,
                VirtualServers virtualServers,
                java.util.function.BiFunction<Dictionary, VirtualServers.VirtualServer, AccessHandler> ownHandlers,
                ProxyConfig[] ownProxies) {
            this.started = started;
            this.config = config;
            this.registry = registry;
            this.auth = auth;
            this.handlerFactory = handlerFactory;
            this.radsec = radsec;
            this.coa = coa;
            this.proxy = proxy;
            this.tacacs = tacacs;
            this.virtualServers = virtualServers;
            this.ownHandlers = ownHandlers;
            this.ownProxies = ownProxies;
        }

        RadiusServer run() {
            dictionaryAndHandlers();
            accounting();
            clusterClient();
            if (auth.enabled()) {
                authentication();
            }
            if (link != null) {
                radsecAgent = new RadsecAgent(
                        radsec,
                        registry,
                        link,
                        auth.enabled(),
                        System::nanoTime,
                        virtualServers); // their RadSec, TCP and DTLS listeners and pools (V5b, V5c)
                socketAgents.add(radsecAgent);
            }
            if (tacacs.enabled()) {
                tacacs();
            }
            queries =
                    new ClusterQueries(); // CoA's sessions, and the sinks' state for the API (whether CoA is on or not)
            client.queries(queries);
            if (coa.enabled()) {
                dynamic = new DynamicAuthorization(coa, config.listenHost(), link);
                socketAgents.add(dynamic);
            }
            threads();
            if (dynamic != null) {
                dynamicAuthorization();
            }
            return server();
        }

        /** The dictionary, default's access handler and each virtual server's own (ADR 0074, V2a). */
        private void dictionaryAndHandlers() {
            DictionaryLoader.Builder dictionaries = DictionaryLoader.builder().addBundledFreeRadius(ParseMode.LENIENT);
            if (config.dictionaryDir() != null) {
                dictionaries.addDirectory(config.dictionaryDir(), ParseMode.LENIENT);
            }
            dictionary = dictionaries.load();
            dictionary.warnings().forEach(w -> LOG.warn("dictionary: {}", w));
            handler = auth.enabled() ? handlerFactory.apply(dictionary) : null;
            if (handler instanceof AutoCloseable c) {
                started.add(c); // identity stores: connections, files
            }
            if (auth.enabled() && handler == null) {
                throw new IllegalArgumentException("authentication enabled without an access handler");
            }
            // ADR 0074, V2a: a virtual server with auth settings of its own decides with a handler of its own
            // (always, with authentication: a reload may add a virtual server with settings of its own, V5a)
            if (auth.enabled()) {
                AccessHandler[] handlers = new AccessHandler[virtualServers.size()];
                handlers[0] = handler;
                for (int i = 1; i < handlers.length; i++) {
                    VirtualServers.VirtualServer v = virtualServers.get(i);
                    AccessHandler own = ownHandlers == null || v == null ? null : ownHandlers.apply(dictionary, v);
                    if (own != null && own != handler && own instanceof AutoCloseable c) {
                        started.add(c); // a virtual server's own stores
                    }
                    handlers[i] = own != null ? own : handler;
                }
                byVirtualServer = new VirtualServerHandlers(handlers);
            }
        }

        /** The media driver, the stream entries and the accounting agent with its virtual servers. */
        private void accounting() {
            driver = started.add(MediaDriver.launchEmbedded(new MediaDriver.Context()
                    .aeronDirectoryName(config.aeronDir())
                    .threadingMode(ThreadingMode.SHARED)
                    .publicationTermBufferLength(config.profile().termLength())
                    .ipcTermBufferLength(config.profile().ipcTermLength())
                    .dirDeleteOnStart(true)
                    .dirDeleteOnShutdown(true)));
            link = radsec.enabled() // the stream entries by index, which a reload replaces (S4)
                    ? new RadsecLink(StreamClients.of(
                            registry,
                            radsec.clients(),
                            radsec.dtls().clients(),
                            radsec.plain().clients(),
                            StreamClients.NONE))
                    : null;
            udp = new UdpAgent(
                    config,
                    registry,
                    VendorFormats.from(dictionary),
                    toCluster,
                    fromCluster,
                    stats,
                    System::nanoTime,
                    link);
            socketAgents.add(udp);
            // who each virtual server is, for the agent, the workers and CoA alike: one table, one write per reload
            directory = new VirtualServerDirectory(virtualServers);
            if (byVirtualServer != null) {
                byVirtualServer.directory(directory); // names its own stores' metrics
            }
            udp.virtualServers(virtualServers, virtualServerStats, directory);
        }

        /** The cluster client, with the reservations of simultaneous use when there is authentication. */
        private void clusterClient() {
            AeronCluster.Context clusterContext = new AeronCluster.Context()
                    .aeronDirectoryName(driver.aeronDirectoryName())
                    .ingressChannel("aeron:udp?" + config.profile().termLengthParam())
                    .ingressEndpoints(ClusterPorts.ingressEndpoints(config.clusterMembers(), config.clusterBasePort()))
                    .egressChannel("aeron:udp?endpoint=" + config.egressHost() + ":0")
                    .messageTimeoutNs(Duration.ofSeconds(5).toNanos())
                    .errorHandler(t -> LOG.warn("cluster client: {}", t.getMessage()));
            reservations = auth.enabled()
                    ? new ClusterReservations(
                            auth.workers(), config.serverId(), auth.reservationTimeout(), auth.reservationTtl())
                    : null;
            client = new ClusterClientAgent(
                    clusterContext, toCluster, fromCluster, stats, reservations, config.answerTimeout());
        }

        /** The authentication agent, the proxies (default's and the virtual servers' own) and the workers. */
        private void authentication() {
            AccessSlots slots = new AccessSlots(auth.pending());
            authAgent = new AuthAgent(config, auth, registry, slots, authStats, System::nanoTime, link);
            authAgent.virtualServers(virtualServers, virtualServerStats);
            if (proxy.enabled()) {
                authAgent.proxy(proxy, dictionary); // the dictionary resolves rewrites (ADR 0055)
                if (proxy.inner() && handler instanceof StoreAccessHandler stores) {
                    InnerProxy inner = new InnerProxy(proxy);
                    stores.proxyInner(inner); // ADR 0044
                    if (byVirtualServer != null) {
                        for (AccessHandler own : byVirtualServer.own()) {
                            if (own instanceof StoreAccessHandler s) {
                                s.proxyInner(inner); // one with realms of its own gets its own below
                            }
                        }
                    }
                }
            }
            if (ownProxies != null && java.util.Arrays.stream(ownProxies).anyMatch(java.util.Objects::nonNull)) {
                authAgent.proxies(ownProxies, dictionary); // ADR 0074, V2b
                for (VirtualServers.VirtualServer v : virtualServers.all()) {
                    ProxyConfig own = ownProxies[v.index()];
                    AccessHandler h = byVirtualServer == null ? null : byVirtualServer.forVirtualServer(v.index());
                    if (own != null && h != handler && h instanceof StoreAccessHandler s) {
                        // its inner users go to its own realms, or none: never default's
                        s.proxyInner(own.enabled() && own.inner() ? new InnerProxy(own) : null);
                    }
                }
            }
            socketAgents.add(authAgent);
            for (int w = 0; w < auth.workers(); w++) {
                // workers may wait on an identity store: a parking idle strategy, never a busy spin
                AccessWorker worker = new AccessWorker(
                        w,
                        slots,
                        byVirtualServer, // picks the request's virtual server's handler
                        authStats,
                        coa.disconnectOldest()
                                ? new DisconnectOldest(
                                        reservations.forWorker(w), coaHolder::get, coa.simultaneousUseWait())
                                : reservations.forWorker(w));
                worker.virtualServers(directory); // ADR 0074: its users' keys (V3), its name logged (V4)
                worker.virtualServerStats(virtualServerStats); // its decisions per virtual server
                workers.add(worker);
                runnerList.add(new AgentRunner(
                        new org.agrona.concurrent.BackoffIdleStrategy(10, 20, 1_000, 1_000_000),
                        ServerAssembly::error,
                        null,
                        worker));
            }
        }

        /** The TACACS+ agent: its logins through the access workers, its authorization workers, its accounting. */
        private void tacacs() {
            TacacsLink tacacsLink = null;
            // the devices by index, published by the agent and read by the authorization workers (S4b)
            java.util.concurrent.atomic.AtomicReference<TacacsDevices> tacacsDevices =
                    new java.util.concurrent.atomic.AtomicReference<>(TacacsDevices.NONE);
            if (authAgent != null) { // logins decided by the workers, as Access-Requests (ADR 0070)
                tacacsLink = new TacacsLink(new NasClient[0]); // the agent puts its devices in
                authAgent.tacacs(tacacsLink);
            }
            TacacsAuthorizations authorizations = null;
            if (tacacs.authorization().enabled()) { // command authorization on workers of its own (ADR 0070)
                authorizations = new TacacsAuthorizations(tacacs.authorization().pending(), tacacs.maxBody());
                TacacsRulesFile rules = new TacacsRulesFile(
                        tacacs.authorization().rules(),
                        tacacs.authorization().reload(),
                        name -> registry.clients().stream()
                                .anyMatch(n -> n.name().equals(name)),
                        System::currentTimeMillis);
                authorizations.rules(rules);
                TacacsAuthorizer.Groups groups = handler instanceof StoreAccessHandler stores
                        ? TacacsAuthorizer.of(stores)
                        : TacacsAuthorizer.Groups.NONE;
                authorizations.groups(groups); // the dry run asks the stores as the workers do (ADR 0080)
                java.util.function.IntFunction<String> devices =
                        i -> tacacsDevices.get().name(i); // as reloaded
                VirtualServerDirectory names = directory;
                java.util.function.IntFunction<String> deviceVirtualServers = i -> names == null
                        ? VirtualServers.DEFAULT
                        : names.table()
                                .entry(tacacsDevices.get().virtualServerOf(i))
                                .name();
                for (int w = 0; w < tacacs.authorization().workers(); w++) {
                    // workers may wait on a directory: a parking idle strategy, never a busy spin
                    runnerList.add(new AgentRunner(
                            new org.agrona.concurrent.BackoffIdleStrategy(10, 20, 1_000, 1_000_000),
                            ServerAssembly::error,
                            null,
                            new TacacsAuthorizer(w, authorizations, rules, groups, devices, deviceVirtualServers)));
                }
            }
            TacacsClusterLink tacacsCluster = new TacacsClusterLink(); // accounting through the cluster (ADR 0070)
            client.tacacs(tacacsCluster);
            tacacsAgent = new TacacsAgent(
                    tacacs,
                    registry,
                    System::nanoTime,
                    tacacsLink,
                    authorizations,
                    tacacsCluster,
                    config.serverId(),
                    virtualServers, // their TACACS+ listeners and pools (V5d)
                    tacacsDevices);
            socketAgents.add(tacacsAgent);
        }

        /** The agents' threads: one each, or one for all the socket agents and the cluster client together. */
        private void threads() {
            if (config.dedicatedThreads()) {
                for (org.agrona.concurrent.Agent agent : socketAgents) {
                    runnerList.add(new AgentRunner(
                            Profile.idleStrategy(config.idleStrategy()), ServerAssembly::error, null, agent));
                }
                runnerList.add(new AgentRunner(
                        Profile.idleStrategy(config.idleStrategy()), ServerAssembly::error, null, client));
            } else {
                socketAgents.add(client);
                runnerList.add(new AgentRunner(
                        Profile.idleStrategy(config.idleStrategy()),
                        ServerAssembly::error,
                        null,
                        new CompositeAgent(socketAgents)));
            }
            for (AgentRunner runner : runnerList) {
                AgentRunner.startOnThread(runner);
                started.add(runner); // the agent's thread, its sockets, or a worker
            }
        }

        /** CoA and Disconnect: the service, the sweep of the stores, the API and the relay from home servers. */
        private void dynamicAuthorization() {
            coaService = new CoaService(coa, registry, queries, dynamic, dictionary, link, radsecAgent);
            coaService.directory(directory); // CoA by user names its virtual server (V3)
            if (authAgent != null) { // a relayed CoA's users: of every virtual server on default's realms
                AuthAgent agent = authAgent;
                coaService.sharesDefaultProxy(index -> agent.proxy(index) == agent.proxy(0));
            }
            coaHolder.set(coaService);
            if (coa.sweep().enabled() && handler instanceof StoreAccessHandler stores) {
                sweep = new StoreSweep(coa.sweep(), coaService, stores);
                VirtualServerHandlers byVs = byVirtualServer;
                CoaService names = coaService;
                AccessHandler defaults = handler;
                sweep.sweptVirtualServer(
                        nas -> { // default's stores decide only these sessions' users
                            int index = registry.virtualServerOf(nas);
                            boolean own = byVs != null && byVs.forVirtualServer(index) != defaults;
                            return own ? null : names.virtualServerOf(nas);
                        });
                sweep.start();
                started.onFailure(sweep::stop);
            }
            VirtualServers atStart = virtualServers;
            coaTokens = ApiTokens.of(
                    "coa.api.token",
                    coa.token() == null ? "" : coa.token(),
                    () -> built != null ? built.virtualServers() : atStart); // those in use, once it runs
            if (coaTokens.any()) { // coa.api.token, or a virtual server's own (ADR 0074, V4c)
                coaApi = new CoaApi(coaService, coaTokens);
                started.onFailure(coaApi::close);
            }
            if (proxy.coaRelay()) {
                coaRelay = new CoaRelay(proxy, coaService, config.listenHost());
                started.onFailure(coaRelay::close);
                try {
                    coaRelay.start();
                } catch (java.io.IOException e) {
                    throw new IllegalStateException(
                            "cannot bind the CoA relay to " + config.listenHost() + ":" + proxy.coaPort(), e);
                }
            }
        }

        /** The server made of the parts, once they all run. */
        private RadiusServer server() {
            RadiusServer radiusServer = new RadiusServer(new RadiusServer.Parts(
                    config,
                    stats,
                    driver,
                    udp,
                    authAgent,
                    authStats,
                    handler,
                    runnerList,
                    reservations,
                    radsecAgent,
                    workers,
                    registry,
                    dictionary,
                    registry.dynamic(),
                    dynamic,
                    coaService,
                    sweep,
                    coaApi,
                    coaRelay,
                    tacacsAgent,
                    virtualServers,
                    virtualServerStats,
                    byVirtualServer,
                    ownHandlers,
                    directory,
                    queries));
            built = radiusServer; // the CoA API's tokens follow its virtual servers from now on
            LOG.info(
                    "RADIUS server {} started: {} NAS, cluster {}, {} threads",
                    config.serverId(),
                    registry.clients().size(),
                    ClusterPorts.ingressEndpoints(config.clusterMembers(), config.clusterBasePort()),
                    config.dedicatedThreads() ? "dedicated" : "shared");
            return radiusServer;
        }
    }

    private static OneToOneRingBuffer ring() {
        return new OneToOneRingBuffer(new UnsafeBuffer(
                BufferUtil.allocateDirectAligned(RING_CAPACITY + RingBufferDescriptor.TRAILER_LENGTH, 64)));
    }

    private static void error(Throwable t) {
        LOG.error("RADIUS server agent error", t);
    }

    /**
     * The NAS entries allowed over RadSec, then those allowed over DTLS, each with the secret of that transport; the
     * same ids as over UDP, so events dedup across all three.
     */
}

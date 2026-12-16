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
import org.agrona.CloseHelper;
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
 * access workers, and the CoA service, sweep, API and relay. A failure on the way stops what was started: the threads,
 * the CoA parts, the identity stores and the media driver.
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
        DictionaryLoader.Builder dictionaries = DictionaryLoader.builder().addBundledFreeRadius(ParseMode.LENIENT);
        if (config.dictionaryDir() != null) {
            dictionaries.addDirectory(config.dictionaryDir(), ParseMode.LENIENT);
        }
        Dictionary dictionary = dictionaries.load();
        dictionary.warnings().forEach(w -> LOG.warn("dictionary: {}", w));
        AccessHandler handler = auth.enabled() ? handlerFactory.apply(dictionary) : null;
        if (auth.enabled() && handler == null) {
            throw new IllegalArgumentException("authentication enabled without an access handler");
        }
        // ADR 0074, V2a: a virtual server with auth settings of its own decides with a handler of its own
        // (always, with authentication: a reload may add a virtual server with settings of its own, V5a)
        VirtualServerHandlers byVirtualServer = null;
        if (auth.enabled()) {
            AccessHandler[] handlers = new AccessHandler[virtualServers.size()];
            handlers[0] = handler;
            try {
                for (int i = 1; i < handlers.length; i++) {
                    VirtualServers.VirtualServer v = virtualServers.get(i);
                    AccessHandler own = ownHandlers == null || v == null ? null : ownHandlers.apply(dictionary, v);
                    handlers[i] = own != null ? own : handler;
                }
            } catch (RuntimeException e) {
                for (AccessHandler h : handlers) {
                    if (h != null && h != handler && h instanceof AutoCloseable c) {
                        CloseHelper.quietClose(c);
                    }
                }
                if (handler instanceof AutoCloseable c) {
                    CloseHelper.quietClose(c);
                }
                throw e;
            }
            byVirtualServer = new VirtualServerHandlers(handlers);
        }

        MediaDriver driver = MediaDriver.launchEmbedded(new MediaDriver.Context()
                .aeronDirectoryName(config.aeronDir())
                .threadingMode(ThreadingMode.SHARED)
                .publicationTermBufferLength(config.profile().termLength())
                .ipcTermBufferLength(config.profile().ipcTermLength())
                .dirDeleteOnStart(true)
                .dirDeleteOnShutdown(true));
        try {
            java.util.concurrent.atomic.AtomicReference<CoaService> coaHolder =
                    new java.util.concurrent.atomic.AtomicReference<>();
            ServerStats stats = new ServerStats();
            OneToOneRingBuffer toCluster = ring();
            OneToOneRingBuffer fromCluster = ring();
            java.util.Map<String, Integer> radsecIndex = new java.util.TreeMap<>();
            java.util.Map<String, Integer> dtlsIndex = new java.util.TreeMap<>();
            java.util.Map<String, Integer> tcpIndex = new java.util.TreeMap<>();
            RadsecLink link = radsec.enabled() ? radsecLink(registry, radsec, radsecIndex, dtlsIndex, tcpIndex) : null;
            UdpAgent udp = new UdpAgent(
                    config,
                    registry,
                    VendorFormats.from(dictionary),
                    toCluster,
                    fromCluster,
                    stats,
                    System::nanoTime,
                    link);
            VirtualServerStats virtualServerStats = new VirtualServerStats(VirtualServers.MAX); // grows with reloads
            // who each virtual server is, for the agent, the workers and CoA alike: one table, one write per reload
            VirtualServerDirectory directory = new VirtualServerDirectory(virtualServers);
            udp.virtualServers(virtualServers, virtualServerStats, directory);
            AeronCluster.Context clusterContext = new AeronCluster.Context()
                    .aeronDirectoryName(driver.aeronDirectoryName())
                    .ingressChannel("aeron:udp?" + config.profile().termLengthParam())
                    .ingressEndpoints(ClusterPorts.ingressEndpoints(config.clusterMembers(), config.clusterBasePort()))
                    .egressChannel("aeron:udp?endpoint=" + config.egressHost() + ":0")
                    .messageTimeoutNs(Duration.ofSeconds(5).toNanos())
                    .errorHandler(t -> LOG.warn("cluster client: {}", t.getMessage()));
            ClusterReservations reservations = auth.enabled()
                    ? new ClusterReservations(
                            auth.workers(), config.serverId(), auth.reservationTimeout(), auth.reservationTtl())
                    : null;
            ClusterClientAgent client =
                    new ClusterClientAgent(clusterContext, toCluster, fromCluster, stats, reservations);
            AuthStats authStats = new AuthStats();
            AuthAgent authAgent = null;
            java.util.List<AgentRunner> runnerList = new java.util.ArrayList<>();
            java.util.List<org.agrona.concurrent.Agent> socketAgents =
                    new java.util.ArrayList<>(java.util.List.of(udp));
            java.util.List<AccessWorker> workers = new java.util.ArrayList<>();
            if (auth.enabled()) {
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
                    workers.add(worker);
                    runnerList.add(new AgentRunner(
                            new org.agrona.concurrent.BackoffIdleStrategy(10, 20, 1_000, 1_000_000),
                            ServerAssembly::error,
                            null,
                            worker));
                }
            }
            RadsecAgent radsecAgent = null;
            if (link != null) {
                radsecAgent = new RadsecAgent(
                        radsec,
                        registry,
                        link,
                        radsecIndex,
                        dtlsIndex,
                        tcpIndex,
                        auth.enabled(),
                        System::nanoTime,
                        virtualServers); // their RadSec, TCP and DTLS listeners and pools (V5b, V5c)
                socketAgents.add(radsecAgent);
            }
            TacacsAgent tacacsAgent = null;
            if (tacacs.enabled()) {
                TacacsLink tacacsLink = null;
                if (authAgent != null) { // logins decided by the workers, as Access-Requests (ADR 0070)
                    tacacsLink = new TacacsLink(tacacs.deviceNames().stream()
                            .map(name -> registry.clients().stream()
                                    .filter(n -> n.name().equals(name))
                                    .findFirst()
                                    .orElse(null))
                            .toArray(NasClient[]::new));
                    authAgent.tacacs(tacacsLink);
                }
                TacacsAuthorizations authorizations = null;
                if (tacacs.authorization().enabled()) { // command authorization on workers of its own (ADR 0070)
                    authorizations =
                            new TacacsAuthorizations(tacacs.authorization().pending(), tacacs.maxBody());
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
                    String[] devices = tacacs.deviceNames().toArray(String[]::new);
                    for (int w = 0; w < tacacs.authorization().workers(); w++) {
                        // workers may wait on a directory: a parking idle strategy, never a busy spin
                        runnerList.add(new AgentRunner(
                                new org.agrona.concurrent.BackoffIdleStrategy(10, 20, 1_000, 1_000_000),
                                ServerAssembly::error,
                                null,
                                new TacacsAuthorizer(w, authorizations, rules, groups, devices)));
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
                        virtualServers); // their TACACS+ listeners and pools (V5d)
                socketAgents.add(tacacsAgent);
            }
            ClusterQueries queries = null;
            DynamicAuthorization dynamic = null;
            if (coa.enabled()) {
                queries = new ClusterQueries();
                client.queries(queries);
                dynamic = new DynamicAuthorization(coa, config.listenHost(), link);
                socketAgents.add(dynamic);
            }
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
            }
            CoaService coaService = null;
            StoreSweep sweep = null;
            CoaApi coaApi = null;
            CoaRelay coaRelay = null;
            try { // the threads run from here on: a failure stops them and what was started after them
                if (dynamic != null) {
                    coaService = new CoaService(
                            coa, registry, queries, dynamic, dictionary, link, radsecIndex, dtlsIndex, radsecAgent);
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
                        sweep.sweptVirtualServer(
                                nas -> { // default's stores decide only these sessions' users
                                    int index = registry.virtualServerOf(nas);
                                    boolean own = byVs != null && byVs.forVirtualServer(index) != handler;
                                    return own ? null : names.virtualServerOf(nas);
                                });
                        sweep.start();
                    }
                    ApiTokens coaTokens =
                            ApiTokens.of("coa.api.token", coa.token() == null ? "" : coa.token(), virtualServers);
                    if (coaTokens.any()) { // coa.api.token, or a virtual server's own (ADR 0074, V4c)
                        coaApi = new CoaApi(coaService, coaTokens);
                    }
                    if (proxy.coaRelay()) {
                        coaRelay = new CoaRelay(proxy, coaService, config.listenHost());
                        try {
                            coaRelay.start();
                        } catch (java.io.IOException e) {
                            throw new IllegalStateException(
                                    "cannot bind the CoA relay to " + config.listenHost() + ":" + proxy.coaPort(), e);
                        }
                    }
                }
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
                        directory));
                java.util.Map<String, Integer> streamEntries = new java.util.TreeMap<>(); // fixed at start (ADR 0074)
                java.util.Set<String> streamNames = new java.util.TreeSet<>(radsecIndex.keySet());
                streamNames.addAll(dtlsIndex.keySet());
                streamNames.addAll(tcpIndex.keySet());
                streamNames.addAll(tacacs.enabled() ? tacacs.deviceNames() : java.util.List.of());
                for (NasClient c : registry.clients()) {
                    if (streamNames.contains(c.name())) {
                        streamEntries.put(c.name(), registry.virtualServerOf(c));
                    }
                }
                radiusServer.streamEntries(streamEntries);
                LOG.info(
                        "RADIUS server {} started: {} NAS, cluster {}, {} threads",
                        config.serverId(),
                        registry.clients().size(),
                        ClusterPorts.ingressEndpoints(config.clusterMembers(), config.clusterBasePort()),
                        config.dedicatedThreads() ? "dedicated" : "shared");
                return radiusServer;
            } catch (RuntimeException e) {
                if (coaRelay != null) {
                    coaRelay.close();
                }
                if (coaApi != null) {
                    coaApi.close();
                }
                if (sweep != null) {
                    sweep.stop();
                }
                CloseHelper.closeAll(runnerList); // the agents' threads, their sockets and the workers
                if (byVirtualServer != null) {
                    CloseHelper.quietClose(byVirtualServer);
                }
                throw e;
            }
        } catch (RuntimeException e) {
            if (handler instanceof AutoCloseable closeable) {
                CloseHelper.quietClose(closeable); // identity stores: connections, files
            }
            CloseHelper.quietClose(driver);
            throw e;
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
    private static RadsecLink radsecLink(
            NasRegistry registry,
            RadsecConfig radsec,
            java.util.Map<String, Integer> index,
            java.util.Map<String, Integer> dtlsIndex,
            java.util.Map<String, Integer> tcpIndex) {
        java.util.List<NasClient> clients = new java.util.ArrayList<>();
        addLinkClients(registry, radsec.clients(), "radsec", clients, index);
        addLinkClients(registry, radsec.dtls().clients(), "dtls", clients, dtlsIndex);
        java.util.Map<String, RadsecConfig.Client> plain = new java.util.TreeMap<>();
        for (String name : radsec.plain().clients()) {
            registry.clients().stream()
                    .filter(c -> c.name().equals(name))
                    .findFirst()
                    .ifPresent(n -> plain.put(name, new RadsecConfig.Client(n.secret(), null))); // the UDP secret
        }
        addLinkClients(registry, plain, "tcp", clients, tcpIndex);
        return new RadsecLink(clients.toArray(NasClient[]::new));
    }

    private static void addLinkClients(
            NasRegistry registry,
            java.util.Map<String, RadsecConfig.Client> allowed,
            String key,
            java.util.List<NasClient> clients,
            java.util.Map<String, Integer> index) {
        allowed.keySet().stream().sorted().forEach(name -> {
            NasClient n = registry.clients().stream()
                    .filter(c -> c.name().equals(name))
                    .findFirst()
                    .orElseThrow(() -> new io.radiusward.common.config.ConfigException(
                            "nas." + name + "." + key + ": no such NAS entry"));
            index.put(name, clients.size());
            byte[] secret = allowed.get(name).secret();
            // plain TCP has the UDP secret: the entry itself, so a previous secret's overlap holds there too (V2c)
            clients.add(
                    java.util.Arrays.equals(n.secret(), secret) ? n : n.withSecret(secret)); // IPv6 keeps its network
        });
    }
}

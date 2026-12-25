/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.Profile;
import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigArgs;
import io.radiusward.common.logging.Logging;
import io.radiusward.common.management.ManagementServer;
import org.agrona.concurrent.ShutdownSignalBarrier;
import org.apache.logging.log4j.LogManager;

/**
 * {@code radiusward server --config server.properties --config nas-clients.properties}. No static logger:
 * logging is configured first.
 */
public final class ServerMain {

    private ServerMain() {}

    /**
     * SIGHUP reloads the configuration, as {@code systemctl reload} sends it; a failure keeps the running one. Through
     * reflection: {@code sun.misc.Signal} has no public replacement.
     */
    private static void onHangUp(java.util.function.Supplier<String> reload) {
        try {
            Class<?> signalType = Class.forName("sun.misc.Signal");
            Class<?> handlerType = Class.forName("sun.misc.SignalHandler");
            Object handler = java.lang.reflect.Proxy.newProxyInstance(
                    handlerType.getClassLoader(), new Class<?>[] {handlerType}, (proxy, method, arguments) -> {
                        switch (method.getName()) {
                            case "handle" -> {
                                try {
                                    reload.get();
                                } catch (RuntimeException e) {
                                    LogManager.getLogger(ServerMain.class)
                                            .error(
                                                    "configuration not reloaded, the running one stays: {}",
                                                    e.getMessage());
                                }
                                return null;
                            }
                            case "hashCode" -> {
                                return System.identityHashCode(proxy);
                            }
                            case "equals" -> {
                                return proxy == arguments[0];
                            }
                            default -> {
                                return "SIGHUP reload";
                            }
                        }
                    });
            signalType
                    .getMethod("handle", signalType, handlerType)
                    .invoke(null, signalType.getConstructor(String.class).newInstance("HUP"), handler);
        } catch (ReflectiveOperationException | RuntimeException e) { // no SIGHUP on this platform or JDK
            LogManager.getLogger(ServerMain.class)
                    .info("no SIGHUP handler ({}): reload with POST /reload", e.toString());
        }
    }

    public static void main(String[] args) {
        run(args, ShutdownSignalBarrier::new, LogManager::shutdown);
    }

    /**
     * Runs the RADIUS server until the barrier from {@code barriers} is signalled, then drains and stops it.
     * {@code atExit} runs after the stop, once the configuration has loaded: {@link #main} shuts logging down there.
     */
    static void run(String[] args, java.util.function.Supplier<ShutdownSignalBarrier> barriers, Runnable atExit) {
        io.radiusward.common.net.DnsCache.shortLived(); // members are found by name; pods change address (ADR 0062)
        TlsCredentials.statefulSessions(); // before anything loads the JDK's TLS classes
        java.util.List<java.nio.file.Path> files =
                ConfigArgs.files(args, "server --config <file.properties> [--config ...]");
        Config fileConfig = Config.load(files, System.getenv());
        Logging.configure(fileConfig.enumValue("profile", Profile.class, Profile.SMALL));
        ConfigDatabase database = ConfigDatabase.from(fileConfig); // ADR 0074, V6a; null without config.sql.url
        Config config = database == null
                ? withoutDatabase(fileConfig)
                : database.atStart(
                        fileConfig,
                        fileConfig.positive("config.sql.start.timeout", java.time.Duration.ofSeconds(30)),
                        ServerMain::check);
        ServerConfig serverConfig = ServerConfig.from(config);
        NasRegistry registry = NasRegistry.from(config);
        for (String warning : TransportWarnings.of(config)) { // on, but nothing may use it yet
            LogManager.getLogger(ServerMain.class).warn(warning);
        }
        try (ShutdownSignalBarrier barrier = barriers.get();
                RadiusServer radiusServer = RadiusServer.fromConfig(config, registry, AuthPlugins.NONE);
                ManagementServer management = ManagementServer.start(
                        config,
                        9189 + serverConfig.serverId(),
                        radiusServer::health,
                        radiusServer::ready,
                        radiusServer::stateJson,
                        radiusServer::metrics);
                ConfigDatabase rows = database) {
            java.util.function.Supplier<String> reload = rows == null
                    ? () -> radiusServer.reload(withoutDatabase(Config.load(files, System.getenv()))) // ADR 0054
                    : () -> rows.reloadFile(Config.load(files, System.getenv()), radiusServer::reload);
            if (radiusServer.virtualServerStats() != null) { // ADR 0077: devices listed per entry, at most this many
                radiusServer.virtualServerStats().nas().devices().max(NasDevices.maxOf(config));
            }
            if (rows != null) {
                radiusServer.configDatabase(rows);
                rows.reloadCheck(radiusServer::checkReload); // a write a reload would refuse is refused (V6c)
                rows.tls(radiusServer::tlsInUse); // what each TLS context loaded (ADR 0076, C3)
                rows.proxy(radiusServer::proxyReports); // what each proxy does (S13)
                rows.loaded(radiusServer::loadedReports); // its TACACS+ rules file and NAS entries (ADR 0080)
                rows.drained(radiusServer::drained); // home servers drained for maintenance (ADR 0079)
                rows.refreshDrained(); // at once: a restart keeps them drained, not only from the first poll
                if (radiusServer.virtualServerStats() != null) { // ADR 0075: every server's counts, kept over restarts
                    rows.activity(
                            radiusServer.virtualServerStats().nas(),
                            i -> {
                                VirtualServers.VirtualServer v =
                                        radiusServer.virtualServers().byIndex(i);
                                return v == null ? null : v.name();
                            },
                            config.duration("config.sql.activity", java.time.Duration.ofSeconds(30)));
                }
                rows.start(radiusServer::reload, serverConfig.serverId(), radiusServer::portRows); // config.sql.poll
            }
            onHangUp(reload);
            String reloadToken = config.string("reload.api.token", "").trim();
            if (management != null && !reloadToken.isEmpty()) {
                management.handle("/reload", new ReloadApi(reloadToken, reload));
            }
            ApiTokens configTokens = ApiTokens.of(
                    "config.api.token", config.string("config.api.token", ""), radiusServer::virtualServers);
            if (management != null && configTokens.any()) { // ADR 0074; a virtual server's token sees itself (V4c)
                management.handle("/virtual-servers", new VirtualServersApi(configTokens, radiusServer));
                management.handle("/nas-clients", new NasClientsApi(configTokens, radiusServer)); // ADR 0075
                management.handle("/certificates", new CertificatesApi(configTokens, radiusServer)); // ADR 0076
                ProxyApi proxyApi = new ProxyApi(configTokens, radiusServer); // S13: read-only
                management.handle("/proxy", proxyApi);
                management.handle("/pools", proxyApi);
                management.handle("/loaded", new LoadedApi(configTokens, radiusServer)); // ADR 0080: read-only
                management.handle("/tacacs/", new TacacsApi(configTokens, radiusServer)); // ADR 0080: rules, check
                management.handle("/users", new UsersApi(configTokens, radiusServer)); // ADR 0083: SQL users
                management.handle("/sinks", new SinksApi(configTokens, radiusServer)); // the sinks' state: read-only
            }
            radiusServer.authLog(config); // ADR 0058
            com.sun.net.httpserver.HttpHandler traceApi = radiusServer.trace(config); // ADR 0052
            if (management != null && traceApi != null) {
                management.handle("/trace", traceApi);
            }
            if (management != null && radiusServer.coaApi() != null) {
                management.handle("/coa/", radiusServer.coaApi()); // ADR 0036, with coa.api.token only
            }
            barrier.await();
            drain(radiusServer, config.duration("server.shutdown.drain", java.time.Duration.ZERO));
        } finally {
            atExit.run();
        }
    }

    /**
     * What a start reads of the virtual servers, without opening anything: a row of the configuration database that
     * fails here is left out (ADR 0074, V6a).
     */
    /** A configuration without a configuration database: one naming a stored certificate is refused. */
    private static Config withoutDatabase(Config config) {
        StoredCertificateFiles.noneLeft(config);
        return config;
    }

    static void check(Config config) {
        StoredCertificateFiles.noneLeft(config); // the database resolved its own; any left has none (ADR 0076)
        ServerConfig serverConfig = ServerConfig.from(config);
        AuthConfig auth = AuthConfig.from(config);
        VirtualServers servers = VirtualServers.from(
                config, serverConfig.listenHost(), serverConfig.listenPort(), auth.enabled() ? auth.port() : -1);
        NasRegistry.from(config);
        VirtualServerProxy.from(config, servers);
        // pools that clash: a row of the database is set aside at start, refused before a write (ADR 0079)
        ServerReload.poolsValid(config, servers);
    }

    /** Not ready, still answering, for {@code drain} before the RADIUS server closes (ADR 0062); nothing when zero. */
    static void drain(RadiusServer radiusServer, java.time.Duration drain) {
        if (drain.isZero() || drain.isNegative()) {
            return;
        }
        radiusServer.drain();
        LogManager.getLogger(ServerMain.class).info("draining for {} before shutdown", drain);
        try {
            Thread.sleep(drain.toMillis());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}

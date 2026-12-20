/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.logging.NonBlockingQueueFullPolicy;
import io.radiusward.common.management.Health;
import io.radiusward.common.management.JsonWriter;
import io.radiusward.common.management.JvmMetrics;
import io.radiusward.common.management.PrometheusWriter;
import java.util.List;
import org.agrona.concurrent.AgentRunner;

/**
 * What the RADIUS server reports: {@code /health} and {@code /ready}, {@code /state}, {@code /metrics} and the rows of
 * the configuration database's {@code server_port_state} (ADR 0074, V6d). It reads the server's parts and changes
 * nothing; what a reload replaces (the virtual servers) it asks the server for each time.
 */
final class ServerState {

    private final RadiusServer server;
    private final ServerConfig config;
    private final ServerStats stats;
    private final UdpAgent udpAgent;
    private final AuthAgent authAgent; // null without authentication
    private final AuthStats authStats;
    private final AccessHandler handler;
    private final List<AgentRunner> runners;
    private final ClusterReservations reservations;
    private final RadsecAgent radsecAgent;
    private final TacacsAgent tacacsAgent;
    private final NasRegistry registry;
    private final DynamicClients dynamicClients;
    private final DynamicAuthorization dynamicAuthorization;
    private final CoaService coaService;
    private final StoreSweep sweep;
    private final CoaRelay coaRelay;
    private final VirtualServerStats virtualServerStats;
    private final VirtualServerHandlers virtualServerHandlers;

    ServerState(RadiusServer server, RadiusServer.Parts p) {
        this.server = server;
        this.config = p.config();
        this.stats = p.stats();
        this.udpAgent = p.udpAgent();
        this.authAgent = p.authAgent();
        this.authStats = p.authStats();
        this.handler = p.handler();
        this.runners = List.copyOf(p.runners());
        this.reservations = p.reservations();
        this.radsecAgent = p.radsecAgent();
        this.tacacsAgent = p.tacacsAgent();
        this.registry = p.registry();
        this.dynamicClients = p.dynamicClients();
        this.dynamicAuthorization = p.dynamicAuthorization();
        this.coaService = p.coaService();
        this.sweep = p.sweep();
        this.coaRelay = p.coaRelay();
        this.virtualServerStats = p.virtualServerStats();
        this.virtualServerHandlers = p.virtualServerHandlers();
    }

    /**
     * Virtual server {@code index}'s ports of {@code kinds} other than the ones it listens on: the draining ones, and
     * the reason a new one failed (V5a).
     */
    private static void otherPorts(
            JsonWriter json, java.util.List<ServerPorts.PortReport> reports, int index, PortKind... kinds) {
        StringBuilder draining = new StringBuilder();
        String failed = null;
        java.util.List<PortKind> wanted = java.util.List.of(kinds);
        for (ServerPorts.PortReport p : reports) {
            if (p.virtualServer() != index || !wanted.contains(p.kind())) {
                continue;
            }
            if (p.state() == ServerPorts.PortState.DRAINING) {
                draining.append(draining.isEmpty() ? "" : ",").append(p.port());
            } else if (p.state() == ServerPorts.PortState.FAILED) {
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

    /** Listening; failed when its socket could not be bound (the reason follows); else starting. */
    static String udpState(int localPort, java.util.List<ServerPorts.PortReport> reports, int index, PortKind kind) {
        if (localPort >= 0) {
            return "listening";
        }
        for (ServerPorts.PortReport p : reports) {
            if (p.virtualServer() == index && p.kind() == kind && p.state() == ServerPorts.PortState.FAILED) {
                return "failed";
            }
        }
        return "starting";
    }

    /** Request counts and when they were taken, by virtual server and socket: for requests per minute (V6d). */
    private final java.util.Map<String, long[]> lastRequests = new java.util.HashMap<>();

    /**
     * Every port of every virtual server as this server has it now (V6d): listening ones with their requests per
     * minute since the last call (UDP sockets) and whether {@code server.exposed.ports} has them, draining ones, and
     * new ones that failed to bind with why. For the configuration database's {@code server_port_state}.
     */
    synchronized java.util.List<PortStateRow> portRows() {
        long now = System.nanoTime();
        VirtualServers servers = server.virtualServers();
        java.util.List<PortStateRow> rows = new java.util.ArrayList<>();
        for (VirtualServers.VirtualServer v : servers.all()) {
            server.listening(v).forEach((port, what) -> {
                String[] p = port.split("/");
                int number = Integer.parseInt(p[0]);
                Long perMinute = switch (what) {
                    case ACCOUNTING ->
                        perMinute(v.index() + "/accounting", virtualServerStats.accounting(v.index()), now);
                    case AUTH -> perMinute(v.index() + "/auth", virtualServerStats.access(v.index()), now);
                    default -> null; // counted with the UDP socket of their kind
                };
                rows.add(new PortStateRow(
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
            java.util.List<PortStateRow> rows,
            VirtualServers.VirtualServer v,
            String transport,
            java.util.List<VirtualServerSockets.Port> ports) {
        for (VirtualServerSockets.Port p : ports) {
            if (p.virtualServer() == v.index() && p.state() != VirtualServerSockets.State.LISTENING) {
                rows.add(new PortStateRow(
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
        if (server.draining()) {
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
        java.util.List<ServerPorts.PortReport> reports = server.portReports();
        for (VirtualServers.VirtualServer v : server.virtualServers().all()) {
            json.object(v.name()).field("source", server.source(v.name())).field("host", v.host());
            if (v.accountingPort() >= 0) { // none without RADIUS over UDP (ADR 0074, UDP off)
                json.object("accounting")
                        .field("port", udpAgent.localPort(v.index()))
                        .field(
                                "state",
                                udpState(udpAgent.localPort(v.index()), reports, v.index(), PortKind.ACCOUNTING))
                        .field("requests", virtualServerStats.accounting(v.index()));
                otherPorts(json, reports, v.index(), PortKind.ACCOUNTING);
                json.end();
            }
            if (authAgent != null && v.authPort() >= 0) {
                json.object("auth")
                        .field("port", authAgent.localPort(v.index()))
                        .field("state", udpState(authAgent.localPort(v.index()), reports, v.index(), PortKind.AUTH))
                        .field("requests", virtualServerStats.access(v.index()));
                otherPorts(json, reports, v.index(), PortKind.AUTH);
                json.end();
            }
            if (v.radsecPort() >= 0) { // V5b; default's are in the radsec block
                json.object("radsec")
                        .field("port", server.port(v, PortKind.RADSEC))
                        .field("state", server.port(v, PortKind.RADSEC) > 0 ? "listening" : "failed");
                otherPorts(json, reports, v.index(), PortKind.RADSEC);
                json.end();
            }
            if (v.dtlsPort() >= 0) { // V5c
                json.object("dtls")
                        .field("port", server.port(v, PortKind.DTLS))
                        .field("state", server.port(v, PortKind.DTLS) > 0 ? "listening" : "failed");
                otherPorts(json, reports, v.index(), PortKind.DTLS);
                json.end();
            }
            if (v.tacacsTlsPort() >= 0 || v.tacacsPlainPort() >= 0) { // V5d
                json.object("tacacs");
                if (v.tacacsTlsPort() >= 0) {
                    json.field("tlsPort", server.port(v, PortKind.TACACS_TLS));
                }
                if (v.tacacsPlainPort() >= 0) {
                    json.field("plainPort", server.port(v, PortKind.TACACS_PLAIN));
                }
                json.field(
                        "state",
                        server.port(v, PortKind.TACACS_TLS) > 0 || server.port(v, PortKind.TACACS_PLAIN) > 0
                                ? "listening"
                                : "failed");
                otherPorts(json, reports, v.index(), PortKind.TACACS_TLS, PortKind.TACACS_PLAIN);
                json.end();
            }
            if (v.tcpAuthPort() >= 0) {
                json.object("tcp")
                        .field("authPort", server.port(v, PortKind.TCP_AUTH))
                        .field("accountingPort", server.port(v, PortKind.TCP_ACCOUNTING))
                        .field("state", server.port(v, PortKind.TCP_AUTH) > 0 ? "listening" : "failed");
                otherPorts(json, reports, v.index(), PortKind.TCP_AUTH, PortKind.TCP_ACCOUNTING);
                json.end();
            }
            boolean pools = false;
            for (ConnectionPool p : ConnectionPool.values()) { // each its own (ADR 0074), default's too
                ServerPorts.Pool pool = server.pool(v, p);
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
            java.util.List<String> notExposed = server.notExposed(v);
            if (!notExposed.isEmpty()) { // V5e: listening, but not in server.exposed.ports
                json.field("notExposed", String.join(",", notExposed));
            }
            json.field("authentication", server.authentication(v.index()).own() ? "own" : "default")
                    .field("proxy", server.proxying(v.index()).settings())
                    .field("unknownNas", virtualServerStats.unknownNas(v.index()))
                    .end();
        }
        json.end();
        ConfigDatabase database = server.configDatabase();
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
        for (VirtualServers.VirtualServer v : server.virtualServers().all()) {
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
        poolSamples(w, id, ServerPorts.Pool::size);
        w.gauge(
                "radiusward_server_virtual_server_connections",
                "Connections and DTLS associations open in each virtual server's own pools");
        poolSamples(w, id, ServerPorts.Pool::open);
        w.counter(
                "radiusward_server_virtual_server_connections_refused_total",
                "Connections and DTLS associations refused because their virtual server's pool was full");
        poolSamples(w, id, ServerPorts.Pool::refused);
        w.counter(
                "radiusward_server_virtual_server_unknown_nas_total",
                "Packets from addresses that are no NAS entry of the virtual server they reached");
        for (VirtualServers.VirtualServer v : server.virtualServers().all()) {
            w.sample(virtualServerStats.unknownNas(v.index()), "server", id, "virtual_server", v.name());
        }
        if (authAgent != null) {
            w.counter(
                    "radiusward_server_virtual_server_access_results_total",
                    "Access-Requests decided per virtual server: accepted, rejected or challenged");
            String[] results = {"accepted", "rejected", "challenged"};
            for (VirtualServers.VirtualServer v : server.virtualServers().all()) {
                for (int r = 0; r < results.length; r++) {
                    w.sample(
                            virtualServerStats.decisions(v.index(), r),
                            "server",
                            id,
                            "virtual_server",
                            v.name(),
                            "result",
                            results[r]);
                }
            }
        }
    }

    private void poolSamples(
            PrometheusWriter w, String id, java.util.function.ToDoubleFunction<ServerPorts.Pool> value) {
        for (VirtualServers.VirtualServer v : server.virtualServers().all()) {
            for (ConnectionPool p : ConnectionPool.values()) {
                ServerPorts.Pool pool = server.pool(v, p);
                if (pool != null) {
                    w.sample(value.applyAsDouble(pool), "server", id, "virtual_server", v.name(), "pool", p.wireName);
                }
            }
        }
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
            if (virtualServerHandlers != null) { // default's, and the virtual servers' own stores (ADR 0074)
                virtualServerHandlers.writeMetrics(w, id);
            } else if (handler != null) {
                handler.writeMetrics(w, id);
            }
            if (reservations != null) {
                reservations.writeMetrics(w, id);
            }
        }
        writeCertificateExpiry(w, id);
        writeVirtualServers(w, id);
        writeRotations(w, id);
        w.counter(
                "radiusward_server_config_reloads_total",
                "Reloads of the configuration (SIGHUP, POST /reload, the configuration database's changes): applied, or"
                        + " refused and the running one kept");
        w.sample(server.configReloads(true), "server", id, "result", "loaded");
        w.sample(server.configReloads(false), "server", id, "result", "failed");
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
        AuthLog authLog = server.authLog();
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
        java.util.SortedMap<String, TlsCredentials> credentials = credentials();
        if (credentials.isEmpty()) {
            return;
        }
        w.gauge(
                "radiusward_tls_certificate_expiry_timestamp_seconds",
                "When the server certificate in use expires (Unix time), by what it serves");
        credentials.forEach((use, c) -> w.sample(c.notAfterMillis() / 1000.0, "server", id, "use", use));
    }

    /**
     * Every TLS context this server serves, by use: {@code eap}, {@code radsec} (RadSec and DTLS), {@code tacacs}, and
     * a virtual server's own as {@code eap:<name>}, {@code radsec:<name>}, {@code tacacs:<name>}.
     */
    java.util.SortedMap<String, TlsCredentials> credentials() {
        java.util.TreeMap<String, TlsCredentials> credentials = new java.util.TreeMap<>();
        if (handler instanceof StoreAccessHandler stores && stores.eapTls() != null) {
            credentials.put("eap", stores.eapTls());
        }
        if (virtualServerHandlers != null) { // a virtual server's own EAP certificate (ADR 0074, V2a)
            for (VirtualServers.VirtualServer v : server.virtualServers().all()) {
                AccessHandler h = virtualServerHandlers.forVirtualServer(v.index());
                if (v.index() > 0 && h != handler && h instanceof StoreAccessHandler own && own.eapTls() != null) {
                    credentials.put("eap:" + v.name(), own.eapTls());
                }
            }
        }
        if (radsecAgent != null && radsecAgent.credentials() != null) {
            credentials.put("radsec", radsecAgent.credentials());
            radsecAgent.ownCredentials().forEach((name, c) -> credentials.put("radsec:" + name, c)); // ADR 0074
        }
        if (tacacsAgent != null && tacacsAgent.credentials() != null) {
            credentials.put("tacacs", tacacsAgent.credentials());
            tacacsAgent.ownCredentials().forEach((name, c) -> credentials.put("tacacs:" + name, c));
        }
        return credentials;
    }
}

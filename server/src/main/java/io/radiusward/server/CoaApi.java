/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.ItemParser;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeoutException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The RADIUS server's CoA API on its management port (ADR 0036), only with {@code coa.api.token}:
 *
 * <pre>
 * POST /coa/disconnect?user=alice                       every active session of the user (of default)
 * POST /coa/disconnect?user=alice&amp;virtual-server=harbour  …of the user of that virtual server (ADR 0074)
 * POST /coa/disconnect?nas=core&amp;session=0000ABCD        one session (NAS entries without device identity)
 * POST /coa/disconnect?session-key=&lt;uuid&gt;               one session by its key, as the sinks store it (any entry)
 * POST /coa/update?user=alice      body: attribute list  CoA-Request, e.g. Session-Timeout = 600, Filter-Id = "x"
 * POST /coa/close?session-key=&lt;uuid&gt;                    close a session its NAS no longer has, in the cluster (ADR 0082)
 * Authorization: Bearer &lt;coa.api.token&gt;
 * </pre>
 *
 * Answers JSON: one result per session ({@code ack}, {@code nak} with the Error-Cause, {@code timeout},
 * {@code unreachable}). Each request is handled on a virtual thread of its own, so a slow NAS holds up neither
 * {@code /health} nor the other requests; at most {@value #IN_FLIGHT} wait at once, beyond that a 503 says busy.
 */
final class CoaApi implements HttpHandler {

    private static final Logger LOG = LogManager.getLogger(CoaApi.class);

    private final CoaService service;
    private final ApiTokens tokens;
    /**
     * Each request on a virtual thread of its own: a request waits for its NAS's answer, seconds when the NAS is slow
     * or silent, so a fixed pool held every other request behind a few such waits (the console sends many at once).
     */
    private final ExecutorService executor = Executors.newThreadPerTaskExecutor(
            Thread.ofVirtual().name("coa-api-", 0).factory());

    /** At most this many requests waiting for their NAS at once; beyond, 503 at once, so the port cannot be flooded. */
    static final int IN_FLIGHT = 512;

    private final int inFlightMax;
    private final java.util.concurrent.Semaphore inFlight;

    CoaApi(CoaService service, String token) {
        this(service, ApiTokens.single(token)); // coa.api.token's length is checked with the CoA settings
    }

    /** With {@code coa.api.token} and each virtual server's own token (ADR 0074, V4c). */
    CoaApi(CoaService service, ApiTokens tokens) {
        this(service, tokens, IN_FLIGHT);
    }

    /** With at most {@code inFlightMax} requests waiting at once (tests). */
    CoaApi(CoaService service, ApiTokens tokens, int inFlightMax) {
        this.service = service;
        this.tokens = tokens;
        this.inFlightMax = inFlightMax;
        this.inFlight = new java.util.concurrent.Semaphore(inFlightMax);
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        ApiTokens.Scope scope = tokens.scope(exchange);
        if (scope == null) {
            HttpJson.error(exchange, 401, "missing or wrong bearer token");
            return;
        }
        if (!exchange.getRequestMethod().equals("POST")) {
            HttpJson.error(exchange, 405, "POST expected");
            return;
        }
        byte[] body = exchange.getRequestBody().readAllBytes();
        if (!inFlight.tryAcquire()) {
            HttpJson.error(exchange, 503, "busy: " + inFlightMax + " requests wait for their NAS already; try again");
            return;
        }
        executor.execute(() -> {
            try {
                answer(exchange, new String(body, StandardCharsets.UTF_8), scope);
            } catch (IOException e) {
                LOG.debug("CoA API answer failed: {}", e.toString());
            } finally {
                inFlight.release();
            }
        });
    }

    private void answer(HttpExchange exchange, String body, ApiTokens.Scope scope) throws IOException {
        String path = exchange.getRequestURI().getPath();
        Map<String, String> q = HttpJson.query(exchange.getRequestURI().getRawQuery());
        if (path.endsWith("/close")) {
            close(exchange, body, q, scope);
            return;
        }
        if (!path.endsWith("/update") && !path.endsWith("/disconnect")) {
            HttpJson.respond(exchange, 404, error("POST /coa/disconnect, /coa/update or /coa/close"));
            return;
        }
        try {
            List<AttributeItem> attributes = body.isBlank() ? List.of() : ItemParser.parse(body, "request body");
            boolean update = path.endsWith("/update");
            if (update == attributes.isEmpty()) {
                HttpJson.respond(
                        exchange,
                        400,
                        error(update ? "/coa/update needs attributes in the body" : "/coa/disconnect takes no body"));
                return;
            }
            List<CoaService.SessionResult> results;
            if (q.containsKey("user")) {
                // a virtual server's token: its own users only (ADR 0074, V4c)
                String vs = q.getOrDefault(
                        "virtual-server", scope.unrestricted() ? VirtualServers.DEFAULT : scope.virtualServer());
                if (!scope.reaches(vs)) {
                    HttpJson.respond(
                            exchange, 403, error("this token reaches virtual server " + scope.virtualServer()));
                    return;
                }
                results = update
                        ? service.changeUser(q.get("user"), vs, attributes)
                        : service.disconnectUser(q.get("user"), vs);
            } else if (q.containsKey("nas") && q.containsKey("session")) {
                String owner;
                try {
                    owner = service.virtualServerOfNas(q.get("nas"));
                } catch (IllegalArgumentException e) {
                    owner = null; // unknown: as another's to a scoped token, so names cannot be probed
                }
                if (!scope.unrestricted() && (owner == null || !scope.reaches(owner))) {
                    HttpJson.respond(
                            exchange, 403, error("this token reaches virtual server " + scope.virtualServer()));
                    return;
                }
                results = service.toSession(q.get("nas"), q.get("session"), attributes);
            } else if (q.containsKey("session-key")) {
                java.util.UUID key;
                try {
                    key = java.util.UUID.fromString(q.get("session-key"));
                } catch (IllegalArgumentException e) {
                    HttpJson.respond(
                            exchange, 400, error("session-key: the session's key, a UUID as the sinks store it"));
                    return;
                }
                service.check(attributes); // a wrong attribute is refused before the session is looked up
                ClusterQueries.Session s = service.activeSession(key);
                if (s != null && !scope.unrestricted()) {
                    String owner = service.virtualServerOf(s);
                    if (owner == null || !scope.reaches(owner)) {
                        HttpJson.respond(
                                exchange, 403, error("this token reaches virtual server " + scope.virtualServer()));
                        return;
                    }
                }
                results = s == null ? List.of() : service.toSession(s, attributes); // ended or unknown: none
            } else {
                HttpJson.respond(
                        exchange,
                        400,
                        error(
                                "user=<name>, nas=<entry>&session=<Acct-Session-Id>, or session-key=<the session's key>"));
                return;
            }
            LOG.info("CoA API {} {}: {} session(s)", path, q, results.size());
            HttpJson.respond(exchange, 200, json(results));
        } catch (IllegalArgumentException e) {
            HttpJson.respond(exchange, 400, error(e.getMessage()));
        } catch (TimeoutException e) {
            HttpJson.respond(exchange, 503, error("the cluster did not answer: " + e.getMessage()));
        } catch (RuntimeException e) {
            LOG.warn("CoA API {} failed", path, e);
            HttpJson.respond(exchange, 500, error(e.toString()));
        }
    }

    /**
     * Closes one open session in the cluster, by its key, without asking its NAS (ADR 0082): for a session the NAS no
     * longer has. 200 {@code {"result":"closed"}}; 404 not open (ended already, or unknown); 409 the cluster does not
     * run state version 13 yet. A virtual server's token closes only its own sessions.
     */
    private void close(HttpExchange exchange, String body, Map<String, String> q, ApiTokens.Scope scope)
            throws IOException {
        if (!body.isBlank()) {
            HttpJson.respond(exchange, 400, error("/coa/close takes no body"));
            return;
        }
        java.util.UUID key;
        try {
            key = java.util.UUID.fromString(q.getOrDefault("session-key", ""));
        } catch (IllegalArgumentException e) {
            HttpJson.respond(exchange, 400, error("session-key: the session's key, a UUID as the sinks store it"));
            return;
        }
        try {
            ClusterQueries.Session s = service.activeSession(key);
            if (s == null) {
                HttpJson.respond(exchange, 404, error("no open session has this key: it ended already, or is unknown"));
                return;
            }
            if (!scope.unrestricted()) {
                String owner = service.virtualServerOf(s);
                if (owner == null || !scope.reaches(owner)) {
                    HttpJson.respond(
                            exchange, 403, error("this token reaches virtual server " + scope.virtualServer()));
                    return;
                }
            }
            ClusterQueries.CloseOutcome outcome = service.queries()
                    .close(key.getMostSignificantBits(), key.getLeastSignificantBits(), CoaService.QUERY_TIMEOUT);
            LOG.info("CoA API: session {} closed by an operator: {}", key, outcome);
            switch (outcome) {
                case CLOSED ->
                    HttpJson.respond(
                            exchange,
                            200,
                            new JsonWriter().field("result", "closed").finish());
                case NOT_OPEN ->
                    HttpJson.respond(
                            exchange, 404, error("no open session has this key: it ended already, or is unknown"));
                default ->
                    HttpJson.respond(
                            exchange,
                            409,
                            error("the cluster does not close sessions yet: it activates state version 13 once every"
                                    + " member runs it"));
            }
        } catch (TimeoutException e) {
            HttpJson.respond(exchange, 503, error("the cluster did not answer: " + e.getMessage()));
        } catch (RuntimeException e) {
            LOG.warn("CoA API close failed", e);
            HttpJson.respond(exchange, 500, error(e.toString()));
        }
    }

    static String json(List<CoaService.SessionResult> results) {
        JsonWriter json = new JsonWriter().array("sessions");
        for (CoaService.SessionResult r : results) {
            json.object()
                    .field("nas", r.nas())
                    .field("session", r.acctSessionId())
                    .field("user", r.user())
                    .field("result", r.outcome().name().toLowerCase(java.util.Locale.ROOT));
            if (r.errorCause() != 0) {
                json.field("errorCause", r.errorCause());
            }
            json.end();
        }
        return json.finish();
    }

    private static String error(String message) {
        return new JsonWriter().field("error", message).finish();
    }

    void close() {
        executor.shutdownNow();
    }
}

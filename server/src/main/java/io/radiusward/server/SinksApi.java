/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.TimeoutException;

/**
 * {@code GET /sinks} on the management port, with {@code config.api.token}: the sinks as the cluster keeps them (what
 * {@code admin sinks} shows), for the console. Read-only.
 *
 * <pre>
 * {"logPosition":91234,"sinks":[{"name":"postgres","required":true,"detached":false,"resync":false,
 *   "behindBytes":0,"caughtUp":true,"leaseHeld":true,"owner":1,"leaseUntil":"…"}]}
 * </pre>
 *
 * {@code behindBytes}: the log not yet written by the sink (the log's last entry with rows minus its checkpoint). The
 * lag in seconds is the exporter's, on the member holding the lease ({@code radiusward_export_lag_seconds}).
 */
final class SinksApi extends EveryVirtualServerApi {

    static final Duration TIMEOUT = Duration.ofSeconds(5);

    private final java.util.function.Supplier<ClusterQueries> queries;

    SinksApi(ApiTokens tokens, RadiusServer server) {
        this(tokens, server::queries);
    }

    SinksApi(ApiTokens tokens, java.util.function.Supplier<ClusterQueries> queries) {
        super("sinks-api", tokens, "the sinks are every virtual server's");
        this.queries = queries;
    }

    @Override
    void answer(HttpExchange exchange) throws IOException {
        if (!exchange.getRequestMethod().equals("GET")) {
            HttpJson.error(exchange, 405, "the sinks are set in the cluster's configuration");
            return;
        }
        ClusterQueries queries = this.queries.get();
        if (queries == null) {
            HttpJson.error(exchange, 503, "this RADIUS server asks the cluster nothing");
            return;
        }
        ClusterQueries.Sinks sinks;
        try {
            sinks = queries.sinks(TIMEOUT);
        } catch (TimeoutException e) {
            HttpJson.error(exchange, 503, "the cluster did not answer: " + e.getMessage());
            return;
        }
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        HttpJson.respond(exchange, 200, json(sinks, Instant.now()));
    }

    static String json(ClusterQueries.Sinks sinks, Instant now) {
        JsonWriter json =
                new JsonWriter().field("logPosition", sinks.logPosition()).array("sinks");
        for (ClusterQueries.Sink s : sinks.sinks()) {
            long behind = Math.max(0, sinks.logPosition() - s.checkpoint());
            boolean held = s.owner() >= 0 && s.leaseExpiry() > now.toEpochMilli();
            json.object()
                    .field("name", s.name())
                    .field("required", s.required())
                    .field("detached", s.detached())
                    .field("resync", s.resync())
                    .field("behindBytes", behind)
                    .field("caughtUp", behind == 0)
                    .field("leaseHeld", held);
            if (held) {
                json.field("owner", s.owner())
                        .field(
                                "leaseUntil",
                                Instant.ofEpochMilli(s.leaseExpiry()).toString());
            }
            json.end();
        }
        return json.end().finish();
    }
}

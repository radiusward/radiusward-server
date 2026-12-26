/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import io.radiusward.common.config.Config;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * {@code /trace} on the management port (ADR 0052): {@code POST /trace?user=|nas=|station=<value>&for=<duration>}
 * adds a condition (default 15 minutes, at most a day), {@code GET /trace} lists them, {@code DELETE /trace} removes
 * those from the API and {@code DELETE /trace/<id>} one. With {@code trace.api.token}, or a virtual server's own
 * (ADR 0074, V4c), which sets conditions that match only requests on its ports, and sees and removes only those.
 */
final class TraceApi implements HttpHandler {

    private final Tracer tracer;
    private final ApiTokens tokens;

    TraceApi(Tracer tracer, ApiTokens tokens) {
        this.tracer = tracer;
        this.tokens = tokens;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        ApiTokens.Scope scope = tokens.scope(exchange);
        if (scope == null) {
            HttpJson.error(exchange, 401, "missing or wrong bearer token");
            return;
        }
        switch (exchange.getRequestMethod()) {
            case "GET" -> HttpJson.respond(exchange, 200, json(tracer.conditions(scope)));
            case "DELETE" -> {
                String path = exchange.getRequestURI().getPath();
                if (path.startsWith("/trace/") && path.length() > "/trace/".length()) { // one condition
                    if (tracer.remove(
                            path.substring("/trace/".length()), scope.unrestricted() ? null : scope.virtualServer())) {
                        HttpJson.respond(exchange, 200, json(tracer.conditions(scope)));
                    } else {
                        HttpJson.error(exchange, 404, "no such trace condition");
                    }
                    return;
                }
                if (scope.unrestricted()) {
                    tracer.clear();
                } else {
                    tracer.clear(scope.virtualServer());
                }
                HttpJson.respond(exchange, 200, json(tracer.conditions(scope)));
            }
            case "POST" -> {
                Map<String, String> q = HttpJson.query(exchange.getRequestURI().getRawQuery());
                Duration duration;
                try {
                    duration = q.containsKey("for")
                            ? Config.of(Map.of("for", q.get("for"))).duration("for")
                            : Duration.ofMinutes(15);
                } catch (RuntimeException e) {
                    HttpJson.error(exchange, 400, "for: a duration such as 10m");
                    return;
                }
                if (duration.isNegative() || duration.isZero() || duration.compareTo(Tracer.MAX_FOR) > 0) {
                    HttpJson.error(exchange, 400, "for: up to 24h");
                    return;
                }
                Tracer.Kind kind = q.containsKey("user")
                        ? Tracer.Kind.USER
                        : q.containsKey("nas")
                                ? Tracer.Kind.NAS
                                : q.containsKey("station") ? Tracer.Kind.STATION : null;
                if (kind == null) {
                    HttpJson.error(exchange, 400, "user=, nas= or station=");
                    return;
                }
                tracer.add(
                        kind,
                        q.get(kind.name().toLowerCase(Locale.ROOT)),
                        duration,
                        scope.virtualServer(),
                        q.get("by"),
                        q.get("reason"));
                HttpJson.respond(exchange, 200, json(tracer.conditions(scope)));
            }
            default -> HttpJson.error(exchange, 405, "GET, POST or DELETE");
        }
    }

    private String json(List<Tracer.Condition> list) {
        JsonWriter json = new JsonWriter()
                .field("maxPerSecond", tracer.maxPerSecond())
                .field("capped", tracer.capped())
                .array("conditions");
        for (Tracer.Condition c : list) {
            json.object();
            if (c.id() != null) {
                json.field("id", c.id());
            }
            if (c.by() != null) {
                json.field("by", c.by());
            }
            if (c.reason() != null) {
                json.field("reason", c.reason());
            }
            if (c.virtualServer() != null) {
                json.field("virtualServer", c.virtualServer());
            }
            json.field(c.kind().name().toLowerCase(Locale.ROOT), c.value())
                    .field(
                            "until",
                            c.until() == Long.MAX_VALUE
                                    ? "configured"
                                    : Instant.ofEpochMilli(c.until()).toString())
                    .end();
        }
        return json.finish();
    }
}

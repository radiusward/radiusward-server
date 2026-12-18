/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import io.radiusward.common.config.ConfigException;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;
import java.util.function.Supplier;

/**
 * {@code POST /reload} on the management port (ADR 0054), with {@code Authorization: Bearer <reload.api.token>}: reads
 * the configuration files again and applies what can change at run time. 200 with what was applied, 400 with the
 * reason when the configuration does not load (nothing changes then).
 */
final class ReloadApi implements HttpHandler {

    private final ApiTokens tokens;
    private final Supplier<String> reload;

    /**
     * @param reload reloads and returns a summary; throws {@link ConfigException} for a configuration that does not load
     */
    ReloadApi(String token, Supplier<String> reload) {
        if (token.length() < 16) {
            throw new ConfigException("reload.api.token: at least 16 characters");
        }
        this.tokens = ApiTokens.single(token);
        this.reload = reload;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        if (tokens.scope(exchange) == null) { // as every API reads its bearer token
            HttpJson.error(exchange, 401, "missing or wrong bearer token");
            return;
        }
        if (!exchange.getRequestMethod().equals("POST")) {
            HttpJson.error(exchange, 405, "POST expected");
            return;
        }
        try {
            HttpJson.respond(
                    exchange,
                    200,
                    new JsonWriter().field("reloaded", reload.get()).finish());
        } catch (ConfigException e) {
            HttpJson.error(exchange, 400, e.getMessage());
        }
    }
}

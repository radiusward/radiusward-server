/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import java.io.IOException;

/**
 * A management API about what is every virtual server's (the rules file, the NAS entries; ADR 0080, 0081): answered on
 * a thread of its own ({@link JsonApi#onOwnThread}), only with {@code config.api.token} itself. No token or a wrong
 * one is a {@code 401}; a virtual server's own token, which sees what its virtual server uses, a {@code 403}.
 */
abstract class EveryVirtualServerApi implements HttpHandler {

    private final ApiTokens tokens;
    private final String refusal;
    private final HttpHandler own;

    /**
     * @param thread the name of its thread
     * @param refusal why a virtual server's token is refused, in a few words
     */
    EveryVirtualServerApi(String thread, ApiTokens tokens, String refusal) {
        this.tokens = tokens;
        this.refusal = refusal;
        this.own = JsonApi.onOwnThread(thread, this::guarded);
    }

    @Override
    public final void handle(HttpExchange exchange) throws IOException {
        own.handle(exchange);
    }

    private void guarded(HttpExchange exchange) throws IOException {
        ApiTokens.Scope scope = tokens.scope(exchange);
        if (scope == null) {
            HttpJson.error(exchange, 401, "missing or wrong bearer token");
        } else if (!scope.unrestricted()) {
            HttpJson.error(exchange, 403, refusal + ": config.api.token");
        } else {
            answer(exchange);
        }
    }

    /** Answers a request with {@code config.api.token} itself. */
    abstract void answer(HttpExchange exchange) throws IOException;
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;

/**
 * What the configuration APIs share ({@code /virtual-servers}, {@code /nas-clients}): answering on a thread of their
 * own, their bodies and refusals.
 */
final class JsonApi {

    private JsonApi() {}

    private static final org.apache.logging.log4j.Logger LOG =
            org.apache.logging.log4j.LogManager.getLogger(JsonApi.class);

    /** One thread per API for the process, however many handlers are made (tests make many). */
    private static final java.util.concurrent.ConcurrentHashMap<String, java.util.concurrent.ExecutorService> THREADS =
            new java.util.concurrent.ConcurrentHashMap<>();

    /** One request's answer, which may fail on the connection. */
    interface Answer {
        void answer(HttpExchange exchange) throws IOException;
    }

    /**
     * A handler that answers on its own thread, {@code thread}: the management server answers on one thread, these
     * APIs may wait on the configuration database, and /health and /ready never wait behind them. A fault of ours is
     * logged and answered 500 if nothing was sent yet; a client gone away just closes the exchange.
     */
    static com.sun.net.httpserver.HttpHandler onOwnThread(String thread, Answer answer) {
        java.util.concurrent.ExecutorService own = THREADS.computeIfAbsent(
                thread,
                name -> java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
                    Thread t = new Thread(r, name);
                    t.setDaemon(true);
                    return t;
                }));
        return exchange -> own.execute(() -> {
            try {
                answer.answer(exchange);
            } catch (IOException e) {
                exchange.close(); // the client went away, or the connection ends for it: nothing half-written stays
            } catch (RuntimeException e) {
                LOG.error(
                        "{} {} failed",
                        exchange.getRequestMethod(),
                        exchange.getRequestURI().getPath(),
                        e);
                try {
                    HttpJson.error(exchange, 500, "the request failed; the RADIUS server's log has why");
                } catch (IOException | RuntimeException alreadyAnswering) {
                    exchange.close();
                }
            }
        });
    }

    static void refused(HttpExchange exchange, ConfigWrites.Refused e) throws IOException {
        if (e.status != 422) {
            HttpJson.error(exchange, e.status, e.getMessage());
            return;
        }
        JsonWriter json = JsonWriter.array();
        for (ConfigWrites.Problem p : e.problems) {
            json.object()
                    .field("field", p.field())
                    .field("message", p.message())
                    .end();
        }
        HttpJson.respond(exchange, 422, json.finish());
    }

    /** The version {@code If-Match} names, as {@code GET} gave it; {@code null} after answering 428 without one. */
    static Long ifMatch(HttpExchange exchange) throws IOException {
        String match = exchange.getRequestHeaders().getFirst("If-Match");
        String version = match == null ? "" : match.replace("\"", "").trim();
        if (!version.matches("\\d{1,18}")) {
            HttpJson.error(exchange, 428, "If-Match: <version> required, as GET returned it");
            return null;
        }
        return Long.parseLong(version);
    }

    /** The request's JSON object, at most 64 KiB. */
    static java.util.Map<String, Object> body(HttpExchange exchange) throws ConfigWrites.Refused, IOException {
        byte[] bytes;
        try (java.io.InputStream in = exchange.getRequestBody()) {
            bytes = in.readNBytes(64 * 1024 + 1);
        }
        if (bytes.length > 64 * 1024) {
            throw new ConfigWrites.Refused(413, "at most 64 KiB");
        }
        try {
            return JsonBody.parse(new String(bytes, java.nio.charset.StandardCharsets.UTF_8));
        } catch (IllegalArgumentException e) {
            throw new ConfigWrites.Refused(400, e.getMessage());
        }
    }

    /** {@code settings}: an object of strings, numbers and booleans, the keys a file's virtual server has. */
    /** {@code secrets}: an object of strings; on a replace a {@code null} removes that secret. */
    static java.util.Map<String, String> secrets(java.util.Map<String, Object> body, boolean nullRemoves)
            throws ConfigWrites.Refused {
        Object secrets = body.getOrDefault("secrets", java.util.Map.of());
        if (!(secrets instanceof java.util.Map<?, ?> map)) {
            throw new ConfigWrites.Refused(
                    422, java.util.List.of(new ConfigWrites.Problem("secrets", "an object expected")));
        }
        java.util.Map<String, String> out = new java.util.TreeMap<>();
        for (java.util.Map.Entry<?, ?> e : map.entrySet()) {
            String key = String.valueOf(e.getKey());
            if (e.getValue() == null && nullRemoves) {
                out.put(key, null);
            } else if (e.getValue() instanceof String v) {
                out.put(key, v);
            } else {
                throw new ConfigWrites.Refused(
                        422,
                        java.util.List.of(new ConfigWrites.Problem(
                                "secrets." + key, nullRemoves ? "a string, or null to remove it" : "a string")));
            }
        }
        return out;
    }

    static java.util.Map<String, String> settings(java.util.Map<String, Object> body) throws ConfigWrites.Refused {
        Object settings = body.getOrDefault("settings", java.util.Map.of());
        if (!(settings instanceof java.util.Map<?, ?> map)) {
            throw new ConfigWrites.Refused(
                    422, java.util.List.of(new ConfigWrites.Problem("settings", "an object expected")));
        }
        java.util.Map<String, String> out = new java.util.TreeMap<>();
        for (java.util.Map.Entry<?, ?> e : map.entrySet()) {
            if (!(e.getValue() instanceof String v)) {
                throw new ConfigWrites.Refused(
                        422,
                        java.util.List.of(new ConfigWrites.Problem(
                                String.valueOf(e.getKey()), "a string, number or boolean expected")));
            }
            out.put(String.valueOf(e.getKey()), v);
        }
        return out;
    }
}

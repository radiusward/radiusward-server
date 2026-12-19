/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;

/** What the configuration APIs share ({@code /virtual-servers}, {@code /nas-clients}): their bodies and refusals. */
final class JsonApi {

    private JsonApi() {}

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

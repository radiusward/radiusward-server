/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * A request body of the management API (ADR 0074, V6c): one JSON object whose values are strings, numbers, booleans,
 * {@code null} or objects of the same. Strict: anything else, or anything after the object, is refused with an
 * {@link IllegalArgumentException} saying where. Off the hot path; no dependency.
 */
final class JsonBody {

    private final String text;
    private int at;

    private JsonBody(String text) {
        this.text = text;
    }

    /** The object in {@code text}: values as {@link String} (numbers and booleans as written), {@code null} or a map. */
    static Map<String, Object> parse(String text) {
        JsonBody p = new JsonBody(text);
        p.space();
        Map<String, Object> object = p.object(0);
        p.space();
        if (p.at != text.length()) {
            throw p.error("nothing expected after the object");
        }
        return object;
    }

    private Map<String, Object> object(int depth) {
        if (depth > 8) {
            throw error("objects nested too deep");
        }
        expect('{');
        Map<String, Object> out = new LinkedHashMap<>();
        space();
        if (peek() == '}') {
            at++;
            return out;
        }
        while (true) {
            space();
            String key = string();
            space();
            expect(':');
            space();
            if (out.containsKey(key)) {
                throw error("\"" + key + "\" twice");
            }
            out.put(key, value(depth));
            space();
            char c = next();
            if (c == '}') {
                return out;
            }
            if (c != ',') {
                throw error("',' or '}' expected");
            }
        }
    }

    private Object value(int depth) {
        char c = peek();
        if (c == '{') {
            return object(depth + 1);
        }
        if (c == '"') {
            return string();
        }
        if (c == '[') {
            throw error("arrays are not taken; give a list as one comma-separated string");
        }
        int start = at;
        while (at < text.length() && "+-.0123456789eEtruefalsn".indexOf(text.charAt(at)) >= 0) {
            at++;
        }
        String word = text.substring(start, at);
        if (word.equals("true") || word.equals("false")) {
            return word;
        }
        if (word.equals("null")) {
            return null;
        }
        if (word.matches("-?(0|[1-9]\\d*)(\\.\\d+)?([eE][+-]?\\d+)?")) {
            return word;
        }
        at = start;
        throw error("a string, number, boolean, null or object expected");
    }

    private String string() {
        expect('"');
        StringBuilder out = new StringBuilder();
        while (true) {
            char c = next();
            if (c == '"') {
                return out.toString();
            }
            if (c < 0x20) {
                throw error("a control character in a string");
            }
            if (c != '\\') {
                out.append(c);
                continue;
            }
            char e = next();
            switch (e) {
                case '"', '\\', '/' -> out.append(e);
                case 'b' -> out.append('\b');
                case 'f' -> out.append('\f');
                case 'n' -> out.append('\n');
                case 'r' -> out.append('\r');
                case 't' -> out.append('\t');
                case 'u' -> {
                    if (at + 4 > text.length()) {
                        throw error("\\u needs four hex digits");
                    }
                    try {
                        out.append((char) Integer.parseInt(text.substring(at, at + 4), 16));
                    } catch (NumberFormatException ex) {
                        throw error("\\u needs four hex digits");
                    }
                    at += 4;
                }
                default -> throw error("unknown escape \\" + e);
            }
        }
    }

    private void space() {
        while (at < text.length() && Character.isWhitespace(text.charAt(at))) {
            at++;
        }
    }

    private char peek() {
        if (at >= text.length()) {
            throw error("unexpected end");
        }
        return text.charAt(at);
    }

    private char next() {
        char c = peek();
        at++;
        return c;
    }

    private void expect(char c) {
        if (next() != c) {
            at--;
            throw error("'" + c + "' expected");
        }
    }

    private IllegalArgumentException error(String what) {
        return new IllegalArgumentException("JSON at " + at + ": " + what);
    }
}

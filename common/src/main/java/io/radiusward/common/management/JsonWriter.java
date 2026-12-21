/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.common.management;

import java.util.Map;
import java.util.TreeMap;

/**
 * Minimal JSON writer for management responses and APIs (no JSON library): objects and arrays, nested as deep as
 * needed, strings escaped (RFC 8259 §7) in one place. Not thread-safe; create one per response. Runs on the management
 * thread, never on the hot path.
 *
 * <pre>{@code
 * new JsonWriter().field("name", "harbour").array("ports").object().field("port", 1812).end().end().finish()
 * // {"name":"harbour","ports":[{"port":1812}]}
 * }</pre>
 */
public final class JsonWriter {

    private final StringBuilder out = new StringBuilder(256);
    /** The containers open, innermost last: {@code {} or {@code [}. */
    private final StringBuilder open = new StringBuilder();

    private boolean first = true;

    /** A writer of one JSON object. */
    public JsonWriter() {
        this('{');
    }

    private JsonWriter(char top) {
        out.append(top);
        open.append(top);
    }

    /** A writer of one JSON array: add its elements with {@link #object()} and {@link #value}. */
    public static JsonWriter array() {
        return new JsonWriter('[');
    }

    public JsonWriter field(String name, long value) {
        name(name);
        out.append(value);
        return this;
    }

    public JsonWriter field(String name, boolean value) {
        name(name);
        out.append(value);
        return this;
    }

    /** A string field; {@code null} is written as JSON {@code null}. */
    public JsonWriter field(String name, String value) {
        name(name);
        string(value);
        return this;
    }

    /** An object of strings in key order, as {@code name}. */
    public JsonWriter fields(String name, Map<String, String> values) {
        object(name);
        new TreeMap<>(values).forEach(this::field);
        return end();
    }

    /** Starts a nested object as {@code name}; close it with {@link #end()}. */
    public JsonWriter object(String name) {
        name(name);
        return push('{');
    }

    /** Starts an object as the next element of an array; close it with {@link #end()}. */
    public JsonWriter object() {
        element();
        return push('{');
    }

    /** Starts a nested array as {@code name}; close it with {@link #end()}. */
    public JsonWriter array(String name) {
        name(name);
        return push('[');
    }

    /** A string as the next element of an array; {@code null} as JSON {@code null}. */
    public JsonWriter value(String value) {
        element();
        string(value);
        return this;
    }

    /**
     * JSON as it is, as the next element of an array: only JSON this program wrote (a {@link #finish()} kept and read
     * back), never text from outside, which this does not check.
     */
    public JsonWriter raw(String json) {
        element();
        out.append(json);
        return this;
    }

    /** JSON as it is, as the value of field {@code name}: as {@link #raw(String)}, only JSON this program wrote. */
    public JsonWriter raw(String name, String json) {
        name(name);
        out.append(json);
        return this;
    }

    /** A number as the next element of an array. */
    public JsonWriter value(long value) {
        element();
        out.append(value);
        return this;
    }

    /** Closes the innermost object or array. */
    public JsonWriter end() {
        char c = open.charAt(open.length() - 1);
        open.setLength(open.length() - 1);
        out.append(c == '{' ? '}' : ']');
        first = false;
        return this;
    }

    /** Closes everything still open and returns the JSON text. */
    public String finish() {
        while (!open.isEmpty()) {
            end();
        }
        return out.toString();
    }

    /** {@code value} as a JSON string literal, or {@code null}. */
    public static String quote(String value) {
        StringBuilder b = new StringBuilder();
        string(b, value);
        return b.toString();
    }

    private JsonWriter push(char c) {
        out.append(c);
        open.append(c);
        first = true;
        return this;
    }

    private void element() {
        if (!first) {
            out.append(',');
        }
        first = false;
    }

    private void name(String name) {
        element();
        string(name);
        out.append(':');
    }

    private void string(String value) {
        string(out, value);
    }

    private static void string(StringBuilder out, String value) {
        if (value == null) {
            out.append("null");
            return;
        }
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }
}

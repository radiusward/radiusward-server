/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Map;
import org.junit.jupiter.api.Test;

/** ADR 0074, V6c: request bodies of the write API, read strictly. */
class JsonBodyTest {

    @Test
    void anObjectOfStringsNumbersBooleansNullsAndObjects() {
        Map<String, Object> m = JsonBody.parse(
                " {\"name\": \"harbour\", \"settings\": {\"auth.port\": 21812,"
                        + " \"on\": true, \"x\": -1.5e3, \"quote\": \"a\\\"b\\\\c\\u00e9\\n\"}, \"gone\": null, \"empty\": {}} ");
        assertThat(m.get("name")).isEqualTo("harbour");
        assertThat(m).containsEntry("gone", null).containsEntry("empty", Map.of());
        @SuppressWarnings("unchecked")
        Map<String, Object> settings = (Map<String, Object>) m.get("settings");
        assertThat(settings)
                .containsEntry("auth.port", "21812")
                .containsEntry("on", "true")
                .containsEntry("x", "-1.5e3")
                .containsEntry("quote", "a\"b\\c\u00e9\n");
        assertThat(JsonBody.parse("{}")).isEmpty();
    }

    @Test
    void anythingElseIsRefusedSayingWhere() {
        assertThatThrownBy(() -> JsonBody.parse("[1]")).hasMessageContaining("'{' expected");
        assertThatThrownBy(() -> JsonBody.parse("{\"a\": [1]}")).hasMessageContaining("arrays are not taken");
        assertThatThrownBy(() -> JsonBody.parse("{\"a\": 1} x")).hasMessageContaining("nothing expected after");
        assertThatThrownBy(() -> JsonBody.parse("{\"a\": 1, \"a\": 2}")).hasMessageContaining("\"a\" twice");
        assertThatThrownBy(() -> JsonBody.parse("{\"a\": 01}")).hasMessageContaining("a string, number");
        assertThatThrownBy(() -> JsonBody.parse("{\"a\": tru}")).hasMessageContaining("a string, number");
        assertThatThrownBy(() -> JsonBody.parse("{\"a\" 1}")).hasMessageContaining("':' expected");
        assertThatThrownBy(() -> JsonBody.parse("{\"a\": 1")).hasMessageContaining("unexpected end");
        assertThatThrownBy(() -> JsonBody.parse("{\"a\": 1;}")).hasMessageContaining("',' or '}' expected");
        assertThatThrownBy(() -> JsonBody.parse("{\"a\": \"\\q\"}")).hasMessageContaining("unknown escape");
        assertThatThrownBy(() -> JsonBody.parse("{\"a\": \"\\u12\"}")).hasMessageContaining("four hex digits");
        assertThatThrownBy(() -> JsonBody.parse("{\"a\": \"\u0001\"}")).hasMessageContaining("control character");
        assertThatThrownBy(() -> JsonBody.parse("{\"a\":".repeat(10) + "1" + "}".repeat(10)))
                .hasMessageContaining("nested too deep");
    }
}

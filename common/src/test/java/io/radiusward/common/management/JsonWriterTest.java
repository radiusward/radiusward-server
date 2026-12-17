/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.common.management;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Map;
import org.junit.jupiter.api.Test;

/** One JSON writer for every management response: objects, arrays, values, escaping. */
class JsonWriterTest {

    @Test
    void objectsArraysAndValuesNestWithTheirCommas() {
        String json = new JsonWriter()
                .field("name", "harbour")
                .field("port", 1812)
                .field("open", true)
                .field("previous", (String) null)
                .array("ports")
                .object()
                .field("socket", "auth")
                .end()
                .object()
                .field("socket", "accounting")
                .end()
                .end()
                .array("stores")
                .value("local")
                .value("ldap")
                .value(3)
                .end()
                .array("none")
                .end()
                .object("authentication")
                .field("settings", "own")
                .end()
                .fields("settings", Map.of("b", "2", "a", "1"))
                .finish();
        assertThat(json)
                .isEqualTo("{\"name\":\"harbour\",\"port\":1812,\"open\":true,\"previous\":null,"
                        + "\"ports\":[{\"socket\":\"auth\"},{\"socket\":\"accounting\"}],"
                        + "\"stores\":[\"local\",\"ldap\",3],\"none\":[],"
                        + "\"authentication\":{\"settings\":\"own\"},\"settings\":{\"a\":\"1\",\"b\":\"2\"}}");
    }

    @Test
    void aTopLevelArrayAndWhatIsLeftOpenIsClosedByFinish() {
        assertThat(JsonWriter.array()
                        .object()
                        .field("field", "auth.port")
                        .end()
                        .value((String) null)
                        .finish())
                .isEqualTo("[{\"field\":\"auth.port\"},null]");
        assertThat(new JsonWriter().object("a").array("b").object().finish()).isEqualTo("{\"a\":{\"b\":[{}]}}");
        assertThat(JsonWriter.array().finish()).isEqualTo("[]");
    }

    @Test
    void stringsAreEscapedInOnePlace() {
        assertThat(JsonWriter.quote("say \"hi\" \\ now")).isEqualTo("\"say \\\"hi\\\" \\\\ now\"");
        assertThat(JsonWriter.quote("tab\tnew\nret\r\u0001")).isEqualTo("\"tab\\tnew\\nret\\r\\u0001\"");
        assertThat(JsonWriter.quote(null)).isEqualTo("null");
        assertThat(new JsonWriter().field("we\"ird", "x").finish()).isEqualTo("{\"we\\\"ird\":\"x\"}");
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.auth;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Map;
import org.junit.jupiter.api.Test;

class StoreContextTest {

    @Test
    void aYesOrNoIsReadStrictlyWithTheStoresNameInErrors() {
        StoreContext context = new StoreContext(
                "corp", Map.of("group.nested", "on", "strip.domain", "off", "bind.anonymous", "maybe"), 4);
        assertThat(context.bool("group.nested", false))
                .as("on means yes, not false")
                .isTrue();
        assertThat(context.bool("strip.domain", true)).isFalse();
        assertThat(context.bool("missing", true)).isTrue();
        assertThatThrownBy(() -> context.bool("bind.anonymous", false))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("auth.store.corp.bind.anonymous: expected true or false, got \"maybe\"");
    }

    @Test
    void anIntegerIsCheckedWithTheStoresNameInErrors() {
        StoreContext context = new StoreContext("corp", Map.of("pool", "0", "size", "8"), 4);
        assertThat(context.integer("size", 1, 1, Integer.MAX_VALUE)).isEqualTo(8);
        assertThat(context.integer("missing", context.workers(), 1, Integer.MAX_VALUE))
                .isEqualTo(4);
        assertThatThrownBy(() -> context.integer("pool", 4, 1, Integer.MAX_VALUE))
                .hasMessage("auth.store.corp.pool: expected at least 1, got \"0\"");
    }
}

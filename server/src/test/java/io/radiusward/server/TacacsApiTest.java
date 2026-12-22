/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

/** How a check matches a device against the members of a device group: names, with {@code *} for any characters. */
class TacacsApiTest {

    @Test
    void membersAreNamesWithStarsNotRegularExpressions() {
        assertThat(TacacsApi.matches(List.of("core.1"), "core.1")).isTrue();
        assertThat(TacacsApi.matches(List.of("core.1"), "coreX1"))
                .as("a dot is a dot")
                .isFalse();
        assertThat(TacacsApi.matches(List.of("sw[1]"), "sw[1]")).isTrue();
        assertThat(TacacsApi.matches(List.of("sw[1]"), "sw1")).isFalse();
        assertThat(TacacsApi.matches(List.of("a*b*"), "a-x-b-y")).isTrue();
        assertThat(TacacsApi.matches(List.of("a*b*"), "ab")).isTrue();
        assertThat(TacacsApi.matches(List.of("a*b*"), "a-x")).isFalse();
        assertThat(TacacsApi.matches(List.of("*"), "anything")).isTrue();
        assertThat(TacacsApi.matches(List.of("harbour-*"), "harbour-"))
                .as("a star may match nothing")
                .isTrue();
        assertThat(TacacsApi.matches(List.of("harbour-*"), "x-harbour-ap"))
                .as("the whole name")
                .isFalse();
        assertThat(TacacsApi.matches(List.of("lab", "harbour-*"), "harbour-ap"))
                .as("any member")
                .isTrue();
        assertThat(TacacsApi.matches(List.of(), "lab")).isFalse();
    }
}

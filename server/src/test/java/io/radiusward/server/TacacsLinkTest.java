/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** The routes of TACACS+ sessions through the auth agent (ADR 0070). */
class TacacsLinkTest {

    @Test
    void aRouteCarriesConnectionSessionAndTheirGenerations() {
        long route = TacacsLink.route(1234, 0x7654_3210, 17, 201);
        assertThat(TacacsLink.tacacs(route)).isTrue();
        assertThat(TacacsLink.connection(route)).isEqualTo(1234);
        assertThat(TacacsLink.connectionGeneration(route)).isEqualTo(0x7654_3210);
        assertThat(TacacsLink.session(route)).isEqualTo(17);
        assertThat(TacacsLink.sessionGeneration(route)).isEqualTo(201);
    }

    @Test
    void neverADatagramsOrARadsecConnectionsRoute() {
        assertThat(TacacsLink.tacacs(RadsecLink.UDP)).isFalse();
        assertThat(TacacsLink.tacacs(RadsecLink.route(5, 0x7FFF_FFFF)))
                .as("RadSec")
                .isFalse();
        long highest = TacacsLink.route(TacacsLink.MAX_CONNECTIONS - 1, 0x7FFF_FFFF, 255, 255);
        assertThat(highest).as("the last connection index is left out").isNotEqualTo(RadsecLink.UDP);
        assertThat(TacacsLink.tacacs(highest)).isTrue();
        assertThat(TacacsLink.tacacs(TacacsLink.route(0, 0, 0, 0))).isTrue();
    }
}

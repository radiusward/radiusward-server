/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.server.PortPlan.Socket;
import io.radiusward.server.PortPlan.Step;
import org.junit.jupiter.api.Test;

/** What a reload does to one port, for UDP sockets and stream listeners alike. */
class PortPlanTest {

    private static final String HOST = "0.0.0.0";

    @Test
    void theSamePortOrAnyPortKeepsTheSocket() {
        Socket current = new Socket(HOST, 2083, 2083);
        assertThat(PortPlan.decide(HOST, 2083, current, null, null)).isEqualTo(Step.KEEP);
        Socket any = new Socket(HOST, 0, 40123);
        assertThat(PortPlan.decide(HOST, 0, any, null, null))
                .as("0: the port bound is kept")
                .isEqualTo(Step.KEEP);
        assertThat(PortPlan.decide(HOST, 2083, current, null, new Socket(HOST, 3000, -1)))
                .as("back as it was: the failed attempt is over")
                .isEqualTo(Step.KEEP);
    }

    @Test
    void anotherPortOrAddressOpensANewSocket() {
        Socket current = new Socket(HOST, 2083, 2083);
        assertThat(PortPlan.decide(HOST, 3083, current, null, null)).isEqualTo(Step.OPEN);
        assertThat(PortPlan.decide("127.0.0.1", 2083, current, null, null)).isEqualTo(Step.OPEN);
        assertThat(PortPlan.decide(HOST, 2083, null, null, null))
                .as("a new kind")
                .isEqualTo(Step.OPEN);
        assertThat(PortPlan.decide(HOST, 2083, new Socket(HOST, 0, 2083), null, null))
                .as("from any port to a fixed one, even the one bound: configured anew")
                .isEqualTo(Step.OPEN);
    }

    @Test
    void movingBackToADrainingPortListensThereAgain() {
        Socket draining = new Socket(HOST, 2083, 2083);
        assertThat(draining.on(HOST, 2083)).isTrue();
        assertThat(new Socket(HOST, 0, 40123).on(HOST, 40123))
                .as("by the port it bound")
                .isTrue();
        assertThat(draining.on(HOST, 0))
                .as("any port: a new socket, never a draining one")
                .isFalse();
        assertThat(draining.on("127.0.0.1", 2083)).isFalse();
        assertThat(PortPlan.decide(HOST, 2083, new Socket(HOST, 3083, 3083), draining, null))
                .isEqualTo(Step.LISTEN_AGAIN);
    }

    @Test
    void aFailedPortIsRetriedInItsOwnPlaceAndAnotherOneEndsIt() {
        Socket failed = new Socket(HOST, 2083, -1);
        assertThat(PortPlan.decide(HOST, 2083, null, null, failed)).isEqualTo(Step.RETRY);
        assertThat(PortPlan.decide(HOST, 0, null, null, new Socket(HOST, 0, -1)))
                .as("any port failed (none free): tried again in its place, no new one each time")
                .isEqualTo(Step.RETRY);
        assertThat(PortPlan.decide(HOST, 3083, null, null, failed)).isEqualTo(Step.OPEN);
        assertThat(PortPlan.decide("127.0.0.1", 2083, null, null, failed)).isEqualTo(Step.OPEN);
    }

    @Test
    void noPortClosesTheKind() {
        assertThat(PortPlan.decide(HOST, -1, new Socket(HOST, 2083, 2083), null, null))
                .isEqualTo(Step.CLOSE);
        assertThat(PortPlan.decide(HOST, -1, null, null, null)).isEqualTo(Step.CLOSE);
    }
}

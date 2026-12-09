/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.common;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

class ClusterPortsTest {

    @Test
    void eachMembersIngressIsAHundredPortsAfterThePreviousOne() {
        assertThat(ClusterPorts.ingressEndpoints(List.of("a", "b", "c"), 9000)).isEqualTo("0=a:9000,1=b:9100,2=c:9200");
        assertThat(ClusterPorts.ingressEndpoints(List.of("only"), 7000)).isEqualTo("0=only:7000");
        assertThat(ClusterPorts.ingressEndpoints(List.of(), 7000)).isEmpty();
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.common;

import java.util.List;

/**
 * Where a cluster member listens: each member has a block of {@link #PER_MEMBER} ports from {@code cluster.base.port},
 * the client ingress first. The members, the RADIUS servers and the admin tool all derive the same addresses from here.
 */
public final class ClusterPorts {

    /** Ports reserved for each member: member {@code i} uses {@code basePort + PER_MEMBER × i} upward. */
    public static final int PER_MEMBER = 100;

    /** The client ingress within a member's block. */
    public static final int INGRESS_OFFSET = 0;

    private ClusterPorts() {}

    /** Aeron Cluster's client ingress endpoints, {@code 0=host:port,1=host:port,...}, in member order. */
    public static String ingressEndpoints(List<String> members, int basePort) {
        StringBuilder endpoints = new StringBuilder();
        for (int i = 0; i < members.size(); i++) {
            if (i > 0) {
                endpoints.append(',');
            }
            endpoints
                    .append(i)
                    .append('=')
                    .append(members.get(i))
                    .append(':')
                    .append(basePort + PER_MEMBER * i + INGRESS_OFFSET);
        }
        return endpoints.toString();
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

/**
 * What one agent takes from a reload, built when the reload is checked (a fault there leaves everything as it was) and
 * put in use in two steps when it commits: its tables by index right after the NAS registry, so an index's entry and
 * its address lookup agree; its sockets last, once everything they serve is in place.
 */
interface ReloadPart {

    /** The entries by index; right after the registry. */
    void tables();

    /** Certificates and listeners: what new connections take; last. */
    void sockets();
}

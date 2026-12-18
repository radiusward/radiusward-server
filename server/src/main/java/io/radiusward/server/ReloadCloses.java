/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.util.Set;

/**
 * What a reload asks an agent to close: the connections of the entries at {@code indexes} that were bound with a
 * table published before the one with {@code serial}. Handed from the reloading thread to the agent's.
 */
record ReloadCloses(Set<Integer> indexes, long serial) {}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.auth;

import java.util.List;
import java.util.Optional;

/**
 * An identity store whose users can be found by part of their name, read-only (ADR 0083): a directory such as Active
 * Directory, whose people are changed in it, not here. The console shows them with their account state and groups.
 */
public interface SearchableStore {

    /**
     * A user as the directory has it: the name a login uses, the full name, the principal name ({@code
     * user@realm}), the entry, its groups (their names) and whether its account may log in.
     */
    record Found(String name, String fullName, String principal, String dn, List<String> groups, boolean enabled) {

        public Found {
            fullName = fullName == null ? "" : fullName;
            principal = principal == null ? "" : principal;
            groups = List.copyOf(groups);
        }
    }

    /** At most {@code limit} users found; {@code more}: the directory has more that match. */
    record Result(List<Found> found, boolean more) {}

    /** Users whose login name holds {@code query} (all of them when it is empty), at most {@code limit}. */
    Result search(String query, int limit) throws StoreUnavailableException;

    /** The user a login named {@code name} would find. */
    Optional<Found> describe(String name) throws StoreUnavailableException;
}

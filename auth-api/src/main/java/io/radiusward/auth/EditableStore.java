/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.auth;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * An identity store whose users can be listed and changed (ADR 0083): the SQL store with {@code writable = true}. The
 * users API checks what is written (names, items, hashes); the store keeps it, one user's rows in one transaction, and
 * refuses a change made from a version that is no longer the user's.
 */
public interface EditableStore {

    /**
     * A user as kept: credentials and check items, reply items, groups in their order; what the FreeRADIUS tables have
     * no place for (full name, when the password was set, created, changed, the version). {@code version} 0: rows
     * written by hand, without radiusward's own; its first save adds them.
     */
    record StoredUser(
            String name,
            String fullName,
            List<String> groups,
            List<AttributeItem> checks,
            List<AttributeItem> replies,
            Instant passwordSetAt,
            Instant created,
            Instant changed,
            long version) {

        public StoredUser {
            fullName = fullName == null ? "" : fullName;
            groups = List.copyOf(groups);
            checks = List.copyOf(checks);
            replies = List.copyOf(replies);
        }
    }

    /**
     * A group as kept: its check items (conditions and limits) and reply items, how many users are in it, its version
     * (0: written by hand, without radiusward's own row).
     */
    record StoredGroup(
            String name,
            List<AttributeItem> checks,
            List<AttributeItem> replies,
            long members,
            Instant changed,
            long version) {

        public StoredGroup {
            checks = List.copyOf(checks);
            replies = List.copyOf(replies);
        }
    }

    /**
     * A page of users in name order; {@code total}: how many there are in all, negative when not counted;
     * {@code next}: the name to go on after, or {@code null} at the end.
     */
    record Page(List<StoredUser> users, long total, String next) {}

    /** Why a change was not made: no such user (404), one of that name already (409), another version (412). */
    final class Refused extends RuntimeException {

        private final int status;

        public Refused(int status, String message) {
            super(message);
            this.status = status;
        }

        public int status() {
            return status;
        }
    }

    /** Which users a list shows: everyone, people (names that are no MAC address), devices (names that are). */
    enum Kind {
        ALL,
        PEOPLE,
        DEVICES
    }

    /**
     * Users of {@code kind} whose name or full name holds {@code query} (case ignored), in {@code group} when given,
     * after the name {@code after}, at most {@code limit}.
     */
    Page list(String query, String group, Kind kind, int limit, String after) throws StoreUnavailableException;

    /**
     * As {@link #list}, for a caller that does not need {@link Page#total()}: a store that counts slowly leaves it out
     * (negative).
     */
    default Page listUncounted(String query, String group, Kind kind, int limit, String after)
            throws StoreUnavailableException {
        return list(query, group, kind, limit, after);
    }

    /**
     * How a device's MAC address is written as its name, as the NAS clients send it as User-Name in MAC
     * authentication: {@code aabbccddeeff} (the common default), upper case, or with {@code :}, {@code -} or Cisco's
     * dots ({@code aabb.ccdd.eeff}).
     */
    default String macFormat() {
        return "aabbccddeeff";
    }

    Optional<StoredUser> get(String name) throws StoreUnavailableException;

    /** The groups users are in or that have items of their own, by name. */
    List<String> groups() throws StoreUnavailableException;

    /** Every group, by name: those users are in and those with items of their own. */
    List<StoredGroup> groupList() throws StoreUnavailableException;

    Optional<StoredGroup> group(String name) throws StoreUnavailableException;

    /** Adds {@code group}; its version is 1. */
    long createGroup(StoredGroup group) throws StoreUnavailableException;

    /** Replaces the items of the group read at {@code version}; its members stay. Its new version. */
    long replaceGroup(StoredGroup group, long version) throws StoreUnavailableException;

    /** Deletes the group read at {@code version}: its items, and its place in every user's groups. */
    void deleteGroup(String name, long version) throws StoreUnavailableException;

    /** Adds {@code user}; its version is 1. */
    long create(StoredUser user) throws StoreUnavailableException;

    /**
     * Replaces the user named by {@code user} as read at {@code version}; {@code keepPassword}: the password items it
     * has stay (a change of name or groups is not a change of password). Its new version.
     */
    long replace(StoredUser user, long version, boolean keepPassword) throws StoreUnavailableException;

    /** Deletes the user as read at {@code version}: every row of it. */
    void delete(String name, long version) throws StoreUnavailableException;
}

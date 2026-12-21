/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/** What the API writes (V6c) and the port state (V6d): the database's tables, or a test's maps. */
interface ConfigStore extends ConfigSource {
    /**
     * A new row with its version; {@code -1} when the name is taken. {@code secrets}: its secret settings, sealed
     * (V6e).
     */
    long create(String name, Map<String, String> settings, String by, byte[] sealed, Map<String, byte[]> secrets)
            throws SQLException;

    /**
     * ConfigRow {@code name} replaced if its version is {@code expected}: the new version, {@code -1} when another one
     * changed it since, {@code -2} when it is gone. {@code sealed}: a new secret; {@code dropSecret}: none any more;
     * {@code put} and {@code drop}: its secret settings set, sealed, and removed (V6e).
     */
    long replace(
            String name,
            Map<String, String> settings,
            long expected,
            String by,
            byte[] sealed,
            boolean dropSecret,
            Map<String, byte[]> put,
            java.util.Set<String> drop)
            throws SQLException;

    /**
     * ConfigRow {@code name} deleted if its version is {@code expected} (its secret goes with it): {@code 0}, {@code -1}
     * when another one changed it since, {@code -2} when it is gone.
     */
    long delete(String name, long expected) throws SQLException;

    /** What {@link #rotate} did. */
    enum Rotation {
        ROTATED,
        /** The virtual server has no catch-all secret. */
        NO_SECRET,
        /** A previous secret is still accepted: another rotation got there first, perhaps on another server. */
        OVERLAP
    }

    /**
     * The secret replaced by {@code sealed}, the old one accepted until {@code until}, unless a previous secret is
     * still accepted at {@code now}. The check and the change are one statement: of two servers rotating at once one
     * finds the overlap, so the secret devices still use is never pushed out of the row.
     */
    Rotation rotate(String name, byte[] sealed, Instant until, Instant now) throws SQLException;

    /** Only the current secret from now on; false without a secret. */
    boolean endOverlap(String name) throws SQLException;

    /**
     * A new NAS entry's row (ADR 0075) with its secrets sealed by key; its version, {@code -1} when the name is taken.
     */
    long createNas(String name, Map<String, String> settings, String by, Map<String, byte[]> sealed)
            throws SQLException;

    /**
     * NAS row {@code name} replaced if its version is {@code expected}: the new version, {@code -1} when another one
     * changed it since, {@code -2} when it is gone. {@code put}: secrets set now; {@code drop}: secrets removed; the
     * others are kept.
     */
    long replaceNas(
            String name,
            Map<String, String> settings,
            long expected,
            String by,
            Map<String, byte[]> put,
            java.util.Set<String> drop)
            throws SQLException;

    /** NAS row {@code name} and its secrets deleted if its version is {@code expected}: {@code 0}, {@code -1}, {@code -2}. */
    long deleteNas(String name, long expected) throws SQLException;

    /** This RADIUS server's ports, replacing what it wrote before. */
    void ports(int serverId, List<PortStateRow> rows) throws SQLException;

    /**
     * Server {@code serverId}'s NAS activity (ADR 0075): {@code changed} entries' rows upserted, its unknown senders
     * upserted, and unknown senders not seen for a day removed. A store without the tables writes nothing.
     */
    default void activity(int serverId, List<NasActivityRows.Activity> changed, List<NasActivityRows.Unknown> unknown)
            throws SQLException {}

    /** Every server's activity rows; server {@code serverId}'s only when {@code serverId >= 0}. */
    default List<NasActivityRows.Activity> activity(int serverId) throws SQLException {
        return List.of();
    }

    /** Every server's unknown senders seen in the last day; server {@code serverId}'s only when it is {@code >= 0}. */
    default List<NasActivityRows.Unknown> unknownSenders(int serverId) throws SQLException {
        return List.of();
    }

    /**
     * Server {@code serverId}'s devices behind NAS entries (ADR 0077): {@code changed} rows upserted, devices not seen
     * for 30 days removed. A store without the table writes nothing.
     */
    default void devices(int serverId, List<NasDevices.Row> changed) throws SQLException {}

    /** The home servers drained for maintenance (ADR 0079), by name. */
    default java.util.Set<String> drainedHomes() throws SQLException {
        return java.util.Set.of();
    }

    /** Home server {@code home} drained by {@code by}; whether it was not already. */
    default boolean drain(String home, String by) throws SQLException {
        throw new SQLException("this store keeps no drained home servers");
    }

    /** Home server {@code home} back in its pools; whether it was drained. */
    default boolean resume(String home) throws SQLException {
        throw new SQLException("this store keeps no drained home servers");
    }

    /** The registered and blocked devices of every entry (ADR 0077, D2), by entry and MAC. */
    default List<NasDevices.Registration> registrations() throws SQLException {
        return List.of();
    }

    /** {@code rows} registered or blocked, each replacing what its entry and MAC had: in one transaction. */
    default void register(List<NasDevices.Registration> rows) throws SQLException {
        throw new SQLException("this store keeps no devices");
    }

    /** Device {@code mac} of entry {@code nas} no longer registered nor blocked; whether it was. */
    default boolean unregister(String nas, String mac) throws SQLException {
        throw new SQLException("this store keeps no devices");
    }

    /** Every server's device rows; server {@code serverId}'s only when {@code serverId >= 0}; one entry's when named. */
    default List<NasDevices.Row> deviceRows(int serverId, String nas) throws SQLException {
        return List.of();
    }

    /**
     * A certificate of the configuration database (ADR 0076): its PEM (a server certificate's chain, or a CA's
     * certificates) and, for a server certificate, its key sealed to {@code certificate/<name>}.
     */
    record StoredCertificate(
            String name, String kind, String pem, byte[] key, long version, Instant changedAt, String changedBy) {

        @Override
        public boolean equals(Object o) {
            return o instanceof StoredCertificate c
                    && name.equals(c.name)
                    && kind.equals(c.kind)
                    && pem.equals(c.pem)
                    && java.util.Arrays.equals(key, c.key)
                    && version == c.version
                    && java.util.Objects.equals(changedAt, c.changedAt)
                    && java.util.Objects.equals(changedBy, c.changedBy);
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(name, kind, pem, java.util.Arrays.hashCode(key), version);
        }

        /** Never the key, not even sealed. */
        @Override
        public String toString() {
            return "StoredCertificate[" + name + ", " + kind + ", version " + version
                    + (key == null ? "" : ", key sealed") + "]";
        }
    }

    /** Every stored certificate, by name. */
    default List<StoredCertificate> certificates() throws SQLException {
        return List.of();
    }

    /** A new stored certificate; its version, {@code -1} when the name is taken. {@code key}: sealed, or none (a CA). */
    default long createCertificate(String name, String kind, String pem, byte[] key, String by) throws SQLException {
        throw new SQLException("certificates are not stored here");
    }

    /**
     * Certificate {@code name} replaced if its version is {@code expected} and its kind {@code kind}: the new version,
     * {@code -1} when another one changed it since (or it is of the other kind), {@code -2} when it is gone.
     */
    default long replaceCertificate(String name, String kind, String pem, byte[] key, long expected, String by)
            throws SQLException {
        throw new SQLException("certificates are not stored here");
    }

    /** Certificate {@code name} deleted if its version is {@code expected}: {@code 0}, {@code -1}, {@code -2}. */
    default long deleteCertificate(String name, long expected) throws SQLException {
        throw new SQLException("certificates are not stored here");
    }

    /** A server's report of one TLS context (ADR 0076, C3); {@code age}: since it was written, by the database's clock. */
    record TlsStateRow(int serverId, String use, String report, Instant updatedAt, Duration age) {}

    /** Server {@code serverId}'s TLS reports, by use, replacing what it wrote before (its rows of other uses go). */
    default void tls(int serverId, Map<String, String> reports) throws SQLException {}

    /** Server {@code serverId}'s proxy reports (S13), by proxy, replacing what it wrote before. */
    default void proxy(int serverId, Map<String, String> reports) throws SQLException {}

    /** Server {@code serverId}'s reports of what it has loaded (ADR 0080), by what, replacing what it wrote before. */
    default void loaded(int serverId, Map<String, String> reports) throws SQLException {}

    /** Every server's reports of what it has loaded, newer than a day. */
    default List<TlsStateRow> loaded() throws SQLException {
        return List.of();
    }

    /** Every server's proxy reports, those not written for a day left out; as TLS reports, {@code use} the proxy. */
    default List<TlsStateRow> proxy() throws SQLException {
        return List.of();
    }

    /** Every server's TLS reports, those not written for a day left out. */
    default List<TlsStateRow> tls() throws SQLException {
        return List.of();
    }

    /**
     * Every server's ports of {@code virtualServer}, {@code stale} when not reported for {@code stale}: by the
     * database's clock, the one that stamped them, so the servers' clocks need not agree.
     */
    List<PortStateRow> ports(String virtualServer, Duration stale) throws SQLException;
}

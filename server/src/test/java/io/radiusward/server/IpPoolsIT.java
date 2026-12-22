/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.common.config.Config;
import io.radiusward.testing.Await;
import io.radiusward.testing.Postgres;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Duration;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * Pools on PostgreSQL (ADR 0050): the table filled from the ranges, an address per device that the device gets again,
 * no address of an open exported session, reuse after the lease, an empty pool, concurrent allocations without
 * duplicates. Skipped where Docker is missing, a failure where it is required.
 */
@Epic("Authentication")
@Feature("IP pools")
@Link(name = "ADR 0050", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0050-ip-pools.md")
class IpPoolsIT {

    private Postgres postgres;

    @AfterEach
    void stop() {
        if (postgres != null) {
            postgres.close();
        }
    }

    private Connection connect() throws Exception {
        return postgres.connect();
    }

    /**
     * A range made smaller (ADR 0079): the addresses taken out are never handed out again, by any RADIUS server; one in use
     * stays with its session (the NAS has it), and a larger range applies at once.
     */
    @Test
    void aSmallerRangeNeverHandsOutTheAddressesTakenOut() throws Exception {
        postgres = Postgres.start();
        try (Connection c = connect();
                Statement s = c.createStatement()) {
            s.execute("CREATE TABLE accounting_session (calling_station_id text, framed_ip inet,"
                    + " stopped_at timestamptz)");
        }
        Map<String, String> wide = new java.util.HashMap<>(Map.of(
                "auth.pools",
                "vpn",
                "auth.pool.vpn.range",
                "10.0.0.1-10.0.0.4",
                "auth.pool.vpn.lease",
                "1s",
                "auth.pool.sql.url",
                postgres.url(),
                "auth.pool.sql.user",
                postgres.user(),
                "auth.pool.sql.password",
                postgres.password()));
        IpPools before = IpPools.from(Config.of(wide));
        IpPools.Pool vpn = before.pool("vpn");
        String inUse = before.allocate(vpn, "alice", "aa-aa");
        try (Connection c = connect();
                Statement s = c.createStatement()) {
            s.execute("INSERT INTO accounting_session VALUES ('aa-aa', '" + inUse + "', NULL)"); // alice online
        }

        Map<String, String> narrow = new java.util.HashMap<>(wide);
        narrow.put("auth.pool.vpn.range", "10.0.0.3-10.0.0.4");
        IpPools after = IpPools.from(Config.of(narrow)); // a reload with the smaller range
        IpPools.Pool smaller = after.pool("vpn");
        Set<String> given = new HashSet<>();
        for (int i = 0; i < 6; i++) {
            String a =
                    Await.value(Duration.ofSeconds(10), "a lease ran out", () -> allocated(after, smaller, "u", null));
            given.add(a);
        }
        assertThat(given).as("only what the range holds now").isSubsetOf(Set.of("10.0.0.3", "10.0.0.4"));
        try (Connection c = connect();
                Statement s = c.createStatement();
                var rs = s.executeQuery("SELECT abbrev(address) FROM ip_pool WHERE pool = 'vpn' ORDER BY address")) {
            List<String> rows = new java.util.ArrayList<>();
            while (rs.next()) {
                rows.add(rs.getString(1));
            }
            assertThat(rows).containsExactly("10.0.0.3", "10.0.0.4");
        }

        IpPools.from(Config.of(wide)); // back to the larger range
        try (Connection c = connect();
                Statement s = c.createStatement();
                var rs = s.executeQuery("SELECT count(*) FROM ip_pool WHERE pool = 'vpn'")) {
            rs.next();
            assertThat(rs.getInt(1)).as("a larger range at once").isEqualTo(4);
        }
    }

    @Test
    void allocateKeepReleaseAndExhaust() throws Exception {
        postgres = Postgres.start();
        try (Connection c = connect();
                Statement s = c.createStatement()) {
            s.execute("CREATE TABLE accounting_session (calling_station_id text, framed_ip inet,"
                    + " stopped_at timestamptz)");
        }
        Map<String, String> values = Map.of(
                "auth.pools", "small, many",
                "auth.pool.small.range", "10.0.0.1-10.0.0.3",
                "auth.pool.small.lease", "2s",
                "auth.pool.many.range", "10.1.0.0/24",
                "auth.pool.sql.url", postgres.url(),
                "auth.pool.sql.user", postgres.user(),
                "auth.pool.sql.password", postgres.password());
        IpPools pools = IpPools.from(Config.of(values));
        IpPools.from(Config.of(values)); // a second RADIUS server: the rows stay
        IpPools.Pool small = pools.pool("small");

        String a = pools.allocate(small, "alice", "aa-aa");
        String b = pools.allocate(small, "bob", "bb-bb");
        assertThat(a).isNotEqualTo(b).startsWith("10.0.0.");
        assertThat(pools.allocate(small, "alice", "aa-aa"))
                .as("the same device, the same address")
                .isEqualTo(a);
        String c = pools.allocate(small, "carol", "cc-cc");
        assertThat(pools.allocate(small, "dave", "dd-dd")).as("all leased").isNull();

        try (Connection conn = connect();
                Statement s = conn.createStatement()) {
            s.execute("INSERT INTO accounting_session VALUES ('aa-aa', '" + a + "', NULL)");
        }
        String d = Await.value(
                Duration.ofSeconds(10), "the leases ran out", () -> allocated(pools, small, "dave", "dd-dd"));
        assertThat(d).as("not alice's: her session is open").isIn(b, c);
        assertThat(pools.allocate(small, "alice", "aa-aa"))
                .as("alice, from her open session")
                .isEqualTo(a);
        try (Connection conn = connect();
                Statement s = conn.createStatement()) {
            s.execute("UPDATE accounting_session SET stopped_at = now()");
        }

        IpPools.Pool many = pools.pool("many");
        ExecutorService executor = Executors.newFixedThreadPool(8);
        try {
            List<Callable<String>> tasks = new java.util.ArrayList<>();
            for (int i = 0; i < 100; i++) {
                String device = "dev-" + i;
                tasks.add(() -> allocated(pools, many, "u", device));
            }
            Set<String> given = new HashSet<>();
            for (Future<String> f : executor.invokeAll(tasks)) {
                assertThat(f.get()).isNotNull();
                given.add(f.get());
            }
            assertThat(given).as("no address twice").hasSize(100);
        } finally {
            executor.shutdown();
        }

        // IPv6 (ADR 0059): delegated prefixes; a prefix stays with its holder while the holder's session is open
        Map<String, String> v6 = new java.util.HashMap<>(values);
        v6.put("auth.pools", "pd");
        v6.put("auth.pool.pd.prefix", "2001:db8:100::/55");
        v6.put("auth.pool.pd.length", "56");
        v6.put("auth.pool.pd.lease", "1s");
        IpPools prefixes = IpPools.from(Config.of(v6));
        IpPools.Pool pd = prefixes.pool("pd");
        String first = prefixes.allocate(pd, "ann", "a6");
        String second = prefixes.allocate(pd, "ben", "b6");
        assertThat(java.util.List.of(first, second))
                .containsExactlyInAnyOrder("2001:db8:100::/56", "2001:db8:100:100::/56");
        assertThat(prefixes.allocate(pd, "cat", "c6")).as("both delegated").isNull();
        try (Connection conn = connect();
                Statement s = conn.createStatement()) {
            s.execute("INSERT INTO accounting_session VALUES ('a6', NULL, NULL)"); // ann's router online
        }
        assertThat(Await.value(
                        Duration.ofSeconds(10), "ben's lease ran out", () -> allocated(prefixes, pd, "cat", "c6")))
                .as("ben's lease ran out, ann is online")
                .isEqualTo(second);
        assertThat(prefixes.allocate(pd, "ann", "a6")).as("ann keeps hers").isEqualTo(first);
        IpPools again = IpPools.from(Config.of(v6)); // a restart: the prefix pool filled again
        assertThat(again.allocate(again.pool("pd"), "ann", "a6"))
                .as("a prefix pool filled again deletes nothing: ann still has hers")
                .isEqualTo(first);
        assertThat(again.allocate(again.pool("pd"), "dan", "d6"))
                .as("and the other is still cat's")
                .isNull();

        IpPools leaseOnly = new IpPools(Map.of("small", small), IpPools.sql(postgres.url(), props(), false));
        assertThat(Await.value(
                        Duration.ofSeconds(10), "a lease ran out", () -> allocated(leaseOnly, small, "erin", "ee-ee")))
                .as("without accounting_session")
                .isNotNull();
    }

    /** An allocation, or {@code null}; for polling until a lease runs out. */
    private static String allocated(IpPools pools, IpPools.Pool pool, String user, String device) {
        try {
            return pools.allocate(pool, user, device);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private java.util.Properties props() {
        java.util.Properties p = new java.util.Properties();
        p.setProperty("user", postgres.user());
        p.setProperty("password", postgres.password());
        return p;
    }
}

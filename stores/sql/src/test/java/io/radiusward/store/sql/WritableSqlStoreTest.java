/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.store.sql;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.EditableStore;
import io.radiusward.auth.EditableStore.StoredUser;
import io.radiusward.auth.IdentityStore;
import io.radiusward.auth.StoreContext;
import io.radiusward.auth.UserRecord;
import io.radiusward.testing.Postgres;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** The SQL store with writable = true (ADR 0083), against PostgreSQL (Testcontainers; skipped without Docker). */
class WritableSqlStoreTest {

    private static Postgres postgres;
    private static final AtomicInteger SCHEMA = new AtomicInteger();

    @BeforeAll
    static void startPostgres() {
        postgres = Postgres.start();
    }

    @AfterAll
    static void stopPostgres() {
        if (postgres != null) {
            postgres.close();
        }
    }

    /** A store over fresh FreeRADIUS tables in a schema of its own, with a user written by hand. */
    private static IdentityStore store() throws Exception {
        return open(newSchema());
    }

    /** Fresh FreeRADIUS tables in a schema of their own, with a user and a group written by hand. */
    private static String newSchema() throws Exception {
        String schema = "w" + SCHEMA.incrementAndGet();
        try (Connection c = postgres.connect();
                Statement st = c.createStatement()) {
            st.execute("CREATE SCHEMA " + schema);
            for (String t : new String[] {"radcheck", "radreply"}) {
                st.execute("CREATE TABLE " + schema + "." + t + " (id serial PRIMARY KEY, username text NOT NULL,"
                        + " attribute text NOT NULL, op varchar(2) NOT NULL DEFAULT '==', value text NOT NULL)");
            }
            for (String t : new String[] {"radgroupcheck", "radgroupreply"}) {
                st.execute("CREATE TABLE " + schema + "." + t + " (id serial PRIMARY KEY, groupname text NOT NULL,"
                        + " attribute text NOT NULL, op varchar(2) NOT NULL DEFAULT '==', value text NOT NULL)");
            }
            st.execute("CREATE TABLE " + schema + ".radusergroup (id serial PRIMARY KEY, username text NOT NULL,"
                    + " groupname text NOT NULL, priority integer NOT NULL DEFAULT 1)");
            st.execute("INSERT INTO " + schema + ".radcheck (username, attribute, op, value) VALUES"
                    + " ('legacy', 'Cleartext-Password', ':=', 'old'), ('legacy', 'NAS-IP-Address', '==', '10.0.0.1')");
            st.execute("INSERT INTO " + schema + ".radgroupreply (groupname, attribute, op, value) VALUES"
                    + " ('printers', 'Filter-Id', '=', 'p')");
        }
        return schema;
    }

    /** A writable store over the tables of {@code schema}. */
    private static IdentityStore open(String schema) throws Exception {
        Map<String, String> settings = new HashMap<>(Map.of(
                "url", postgres.url(), "user", postgres.user(), "password", postgres.password(), "writable", "true"));
        for (String t : List.of(
                "radcheck",
                "radreply",
                "radusergroup",
                "radgroupcheck",
                "radgroupreply",
                "radiusward_user",
                "radiusward_group")) {
            settings.put("table." + t, schema + "." + t); // the store's own way to name tables elsewhere
        }
        return new SqlStoreProvider().create(new StoreContext("main", settings, 2));
    }

    private static StoredUser user(String name, List<String> groups, List<AttributeItem> checks) {
        return new StoredUser(
                name,
                "Jonas Meyer",
                groups,
                checks,
                List.of(new AttributeItem("Framed-IP-Address", "=", "10.21.14.42")),
                null,
                null,
                null,
                0);
    }

    @Test
    void aUserIsAddedChangedAndDeletedAndTheServerReadsItAsWritten() throws Exception {
        try (IdentityStore store = store()) {
            EditableStore users = (EditableStore) store;
            List<AttributeItem> checks = List.of(
                    new AttributeItem("NT-Password", ":=", "44EBBA8D5312B8D611474411F56989AE"),
                    new AttributeItem("Login-Time", ":=", "Wk0800-1800"));
            long v1 = users.create(user("j.meyer", List.of("staff", "building"), checks));
            assertThat(v1).isPositive();
            assertThatThrownBy(() -> users.create(user("j.meyer", List.of(), List.of())))
                    .isInstanceOf(EditableStore.Refused.class)
                    .extracting("status")
                    .isEqualTo(409);

            StoredUser read = users.get("j.meyer").orElseThrow();
            assertThat(read.fullName()).isEqualTo("Jonas Meyer");
            assertThat(read.groups()).containsExactly("staff", "building");
            assertThat(read.checks()).isEqualTo(checks);
            assertThat(read.version()).isEqualTo(v1);
            assertThat(read.passwordSetAt()).isNotNull();
            UserRecord seen = store.lookup("j.meyer").orElseThrow();
            assertThat(seen.groups()).extracting(UserRecord.Group::name).containsExactly("staff", "building");

            // a change of groups keeps the password rows; another version is refused
            StoredUser changed = new StoredUser(
                    "j.meyer",
                    "Jonas M.",
                    List.of("building"),
                    List.of(new AttributeItem("Auth-Type", ":=", "Reject")),
                    List.of(),
                    null,
                    null,
                    null,
                    0);
            assertThatThrownBy(() -> users.replace(changed, 7, true))
                    .isInstanceOf(EditableStore.Refused.class)
                    .extracting("status")
                    .isEqualTo(412);
            long v2 = users.replace(changed, v1, true);
            assertThat(v2).isNotEqualTo(v1);
            StoredUser after = users.get("j.meyer").orElseThrow();
            assertThat(after.checks())
                    .extracting(AttributeItem::attribute)
                    .containsExactlyInAnyOrder("NT-Password", "Auth-Type");
            assertThat(after.groups()).containsExactly("building");
            assertThat(after.replies()).isEmpty();
            assertThat(after.passwordSetAt()).isEqualTo(read.passwordSetAt());

            users.delete("j.meyer", v2);
            assertThat(users.get("j.meyer")).isEmpty();
            assertThat(store.lookup("j.meyer")).isEmpty();
            assertThatThrownBy(() -> users.delete("j.meyer", v2))
                    .isInstanceOf(EditableStore.Refused.class)
                    .extracting("status")
                    .isEqualTo(404);
        }
    }

    @Test
    void aUserWrittenByHandIsListedAtVersionZeroAndKeepsItsOtherItemsWhenChanged() throws Exception {
        try (IdentityStore store = store()) {
            EditableStore users = (EditableStore) store;
            StoredUser legacy = users.get("legacy").orElseThrow();
            assertThat(legacy.version()).isZero();
            assertThat(legacy.fullName()).isEmpty();
            StoredUser renamed = new StoredUser(
                    "legacy", "Old Account", List.of("printers"), legacy.checks(), List.of(), null, null, null, 0);
            assertThat(users.replace(renamed, 0, true)).isPositive();
            StoredUser after = users.get("legacy").orElseThrow();
            assertThat(after.checks())
                    .extracting(AttributeItem::attribute)
                    .containsExactlyInAnyOrder("Cleartext-Password", "NAS-IP-Address");
            assertThat(after.checks())
                    .filteredOn(i -> i.attribute().equals("Cleartext-Password"))
                    .hasSize(1);
            assertThat(after.fullName()).isEqualTo("Old Account");
        }
    }

    @Test
    void usersAreListedByNameOrFullNameAndGroupInPages() throws Exception {
        try (IdentityStore store = store()) {
            EditableStore users = (EditableStore) store;
            for (String n : List.of("anna", "bert", "carl", "dora")) {
                users.create(new StoredUser(
                        n,
                        n.equals("carl") ? "Carl Meyer" : "",
                        n.equals("dora") ? List.of("vpn") : List.of(),
                        List.of(),
                        List.of(),
                        null,
                        null,
                        null,
                        0));
            }
            EditableStore.Page first = users.list("", "", EditableStore.Kind.ALL, 2, null);
            assertThat(first.users()).extracting(StoredUser::name).containsExactly("anna", "bert");
            assertThat(first.total()).isEqualTo(5);
            assertThat(first.next()).isEqualTo("bert");
            assertThat(users.listUncounted("", "", EditableStore.Kind.ALL, 2, null))
                    .as("the same page, not counted")
                    .isEqualTo(new EditableStore.Page(first.users(), -1, "bert"));
            assertThat(users.list("", "", EditableStore.Kind.ALL, 2, first.next())
                            .users())
                    .extracting(StoredUser::name)
                    .containsExactly("carl", "dora");
            assertThat(users.list("meyer", "", EditableStore.Kind.ALL, 10, null).users())
                    .extracting(StoredUser::name)
                    .containsExactly("carl");
            assertThat(users.list("", "vpn", EditableStore.Kind.ALL, 10, null).users())
                    .extracting(StoredUser::name)
                    .containsExactly("dora");
            assertThat(users.list("%", "", EditableStore.Kind.ALL, 10, null).users())
                    .as("a % is no wildcard")
                    .isEmpty();
            assertThat(users.list("_", "", EditableStore.Kind.ALL, 10, null).users())
                    .as("nor is a _")
                    .isEmpty();
            EditableStore.Page full = users.list("", "", EditableStore.Kind.ALL, 5, null);
            assertThat(full.users()).hasSize(5);
            assertThat(full.next())
                    .as("a last page exactly full has none after it")
                    .isNull();
            assertThat(users.list("", "", EditableStore.Kind.ALL, 0, null).users())
                    .as("a limit below 1 is 1")
                    .extracting(StoredUser::name)
                    .containsExactly("anna");
            assertThat(users.groups()).containsExactly("printers", "vpn");
        }
    }

    @Test
    void aStoreThatIsNotWritableIsNoEditableStore() throws Exception {
        Map<String, String> settings =
                new HashMap<>(Map.of("url", postgres.url(), "user", postgres.user(), "password", postgres.password()));
        try (IdentityStore store = new SqlStoreProvider().create(new StoreContext("ro", settings, 1))) {
            assertThat(store).isNotInstanceOf(EditableStore.class);
        }
        try (Connection c = postgres.connect();
                Statement st = c.createStatement();
                ResultSet r = st.executeQuery("SELECT to_regclass('public.radiusward_user') IS NULL")) {
            r.next();
            assertThat(r.getBoolean(1))
                    .as("nothing created in a store that is not writable")
                    .isTrue();
        }
    }

    @Test
    void aGroupIsAddedChangedAndDeletedWithItsMembersKeptUntilThen() throws Exception {
        try (IdentityStore store = store()) {
            EditableStore users = (EditableStore) store;
            assertThat(users.groupList())
                    .extracting(EditableStore.StoredGroup::name)
                    .containsExactly("printers");
            assertThat(users.group("printers").orElseThrow().version())
                    .as("written by hand")
                    .isZero();

            List<AttributeItem> checks = List.of(new AttributeItem("Login-Time", ":=", "Wk0800-1800"));
            List<AttributeItem> replies = List.of(new AttributeItem("Tunnel-Private-Group-Id", ":=", "120"));
            long g1 = users.createGroup(new EditableStore.StoredGroup("staff", checks, replies, 0, null, 0));
            assertThat(g1).isPositive();
            assertThatThrownBy(() ->
                            users.createGroup(new EditableStore.StoredGroup("staff", List.of(), List.of(), 0, null, 0)))
                    .isInstanceOf(EditableStore.Refused.class)
                    .extracting("status")
                    .isEqualTo(409);
            users.create(user("j.meyer", List.of("staff"), List.of()));
            UserRecord seen = store.lookup("j.meyer").orElseThrow();
            assertThat(seen.groups().getFirst().check()).isEqualTo(checks);
            assertThat(seen.groups().getFirst().reply()).isEqualTo(replies);

            EditableStore.StoredGroup staff = users.group("staff").orElseThrow();
            assertThat(staff.members()).isEqualTo(1);
            assertThatThrownBy(() -> users.replaceGroup(
                            new EditableStore.StoredGroup("staff", List.of(), List.of(), 0, null, 0), 9))
                    .isInstanceOf(EditableStore.Refused.class)
                    .extracting("status")
                    .isEqualTo(412);
            long g2 = users.replaceGroup(
                    new EditableStore.StoredGroup(
                            "staff",
                            List.of(),
                            List.of(new AttributeItem("Tunnel-Private-Group-Id", ":=", "130")),
                            0,
                            null,
                            0),
                    g1);
            assertThat(g2).isNotEqualTo(g1);
            assertThat(users.group("staff").orElseThrow().replies())
                    .extracting(AttributeItem::value)
                    .containsExactly("130");
            assertThat(users.get("j.meyer").orElseThrow().groups())
                    .as("its members stay")
                    .containsExactly("staff");

            long memberBefore = users.get("j.meyer").orElseThrow().version();
            users.deleteGroup("staff", g2);
            assertThat(users.group("staff")).isEmpty();
            StoredUser member = users.get("j.meyer").orElseThrow();
            assertThat(member.groups()).as("out of every user's groups").isEmpty();
            assertThat(member.version())
                    .as("its members changed with it: a change read before would bring the group back")
                    .isNotEqualTo(memberBefore);
            assertThatThrownBy(() -> users.replace(user("j.meyer", List.of("staff"), List.of()), memberBefore, true))
                    .isInstanceOf(EditableStore.Refused.class)
                    .extracting("status")
                    .isEqualTo(412);
            assertThatThrownBy(() -> users.deleteGroup("staff", g2))
                    .isInstanceOf(EditableStore.Refused.class)
                    .extracting("status")
                    .isEqualTo(404);
            assertThatThrownBy(() -> users.replaceGroup(
                            new EditableStore.StoredGroup("staff", List.of(), List.of(), 0, null, 0), g2))
                    .isInstanceOf(EditableStore.Refused.class)
                    .extracting("status")
                    .isEqualTo(404);
        }
    }

    @Test
    void peopleAndDevicesAreListedApartByTheirNames() throws Exception {
        try (IdentityStore store = store()) {
            EditableStore users = (EditableStore) store;
            for (String n : List.of("aabbccddeeff", "00:1b:a9:44:20:7f", "0011.2233.4455", "j.meyer")) {
                users.create(new StoredUser(n, "", List.of(), List.of(), List.of(), null, null, null, 0));
            }
            assertThat(users.list("", "", EditableStore.Kind.DEVICES, 10, null).users())
                    .extracting(StoredUser::name)
                    .containsExactly("0011.2233.4455", "00:1b:a9:44:20:7f", "aabbccddeeff");
            assertThat(users.list("", "", EditableStore.Kind.PEOPLE, 10, null).users())
                    .extracting(StoredUser::name)
                    .containsExactly("j.meyer", "legacy");
            assertThat(users.macFormat()).isEqualTo("aabbccddeeff");
        }
    }

    @Test
    void aRefusedChangeLeavesItsConnectionInThePool() throws Exception {
        try (IdentityStore store = store()) {
            EditableStore users = (EditableStore) store;
            long v = users.create(user("j.meyer", List.of(), List.of()));
            int open = ((SqlStore) store).pool.open();
            for (int i = 0; i < 3; i++) {
                assertThatThrownBy(() -> users.replace(user("j.meyer", List.of(), List.of()), v + 100, true))
                        .extracting("status")
                        .isEqualTo(412);
                assertThatThrownBy(() -> users.delete("nobody", 0))
                        .extracting("status")
                        .isEqualTo(404);
                assertThatThrownBy(() -> users.create(user("j.meyer", List.of(), List.of())))
                        .extracting("status")
                        .isEqualTo(409);
            }
            assertThat(((SqlStore) store).pool.open())
                    .as("a 404, 409 or 412 closes no connection: logins share the pool")
                    .isEqualTo(open);
        }
    }

    @Test
    void aUserDeletedAndCreatedAgainNeverGetsAVersionAClientMayStillHold() throws Exception {
        try (IdentityStore store = store()) {
            EditableStore users = (EditableStore) store;
            long first = users.create(user("j.meyer", List.of(), List.of()));
            users.delete("j.meyer", first);
            long again = users.create(user("j.meyer", List.of(), List.of()));
            assertThat(again).isNotEqualTo(first);
            assertThatThrownBy(() -> users.delete("j.meyer", first))
                    .extracting("status")
                    .isEqualTo(412);
            long g = users.createGroup(new EditableStore.StoredGroup("vpn", List.of(), List.of(), 0, null, 0));
            users.deleteGroup("vpn", g);
            assertThat(users.createGroup(new EditableStore.StoredGroup("vpn", List.of(), List.of(), 0, null, 0)))
                    .isNotEqualTo(g);
        }
    }

    @Test
    void versionsGoOnPastThoseWrittenBeforeTheSequence() throws Exception {
        String schema = newSchema();
        try (IdentityStore store = open(schema)) {
            ((EditableStore) store).create(user("j.meyer", List.of(), List.of()));
        }
        try (Connection c = postgres.connect();
                Statement st = c.createStatement()) {
            st.execute("UPDATE " + schema + ".radiusward_user SET version = 50");
            st.execute("DROP SEQUENCE " + schema + ".radiusward_user_version");
        }
        try (IdentityStore store = open(schema)) {
            assertThat(((EditableStore) store).create(user("anna", List.of(), List.of())))
                    .isGreaterThan(50);
        }
    }

    @Test
    void aCreateThatLosesARaceIsAConflictAndAChangeOfAUserDeletedMeanwhileFindsNone() throws Exception {
        String schema = newSchema();
        try (IdentityStore store = open(schema);
                Connection other = postgres.connect()) {
            EditableStore users = (EditableStore) store;
            users.create(user("first", List.of(), List.of())); // the store's tables are there now
            ExecutorService pool = Executors.newSingleThreadExecutor();
            try {
                // another create of the name, not committed yet: this one waits for it, then finds it
                other.setAutoCommit(false);
                try (Statement st = other.createStatement()) {
                    st.execute("INSERT INTO " + schema + ".radiusward_user (username, version) VALUES ('race', 1)");
                }
                Future<Long> create = pool.submit(() -> users.create(user("race", List.of(), List.of())));
                Thread.sleep(300);
                assertThat(create).isNotDone();
                other.commit();
                assertThatThrownBy(create::get)
                        .hasCauseInstanceOf(EditableStore.Refused.class)
                        .cause()
                        .extracting("status")
                        .isEqualTo(409);

                // a change waiting for the lock of a user that is deleted meanwhile
                long v = users.create(user("gone", List.of(), List.of()));
                try (Statement st = other.createStatement()) {
                    st.execute("SELECT 1 FROM " + schema + ".radiusward_user WHERE username = 'gone' FOR UPDATE");
                }
                Future<Long> change = pool.submit(() -> users.replace(user("gone", List.of(), List.of()), v, true));
                Thread.sleep(300);
                assertThat(change).isNotDone();
                try (Statement st = other.createStatement()) {
                    st.execute("DELETE FROM " + schema + ".radcheck WHERE username = 'gone'");
                    st.execute("DELETE FROM " + schema + ".radreply WHERE username = 'gone'");
                    st.execute("DELETE FROM " + schema + ".radiusward_user WHERE username = 'gone'");
                }
                other.commit();
                assertThatThrownBy(change::get)
                        .hasCauseInstanceOf(EditableStore.Refused.class)
                        .cause()
                        .extracting("status")
                        .isEqualTo(404);
            } finally {
                pool.shutdownNow();
            }
        }
    }
}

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
            assertThat(users.create(user("j.meyer", List.of("staff", "building"), checks)))
                    .isEqualTo(1);
            assertThatThrownBy(() -> users.create(user("j.meyer", List.of(), List.of())))
                    .isInstanceOf(EditableStore.Refused.class)
                    .extracting("status")
                    .isEqualTo(409);

            StoredUser read = users.get("j.meyer").orElseThrow();
            assertThat(read.fullName()).isEqualTo("Jonas Meyer");
            assertThat(read.groups()).containsExactly("staff", "building");
            assertThat(read.checks()).isEqualTo(checks);
            assertThat(read.version()).isEqualTo(1);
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
            assertThat(users.replace(changed, 1, true)).isEqualTo(2);
            StoredUser after = users.get("j.meyer").orElseThrow();
            assertThat(after.checks())
                    .extracting(AttributeItem::attribute)
                    .containsExactlyInAnyOrder("NT-Password", "Auth-Type");
            assertThat(after.groups()).containsExactly("building");
            assertThat(after.replies()).isEmpty();
            assertThat(after.passwordSetAt()).isEqualTo(read.passwordSetAt());

            users.delete("j.meyer", 2);
            assertThat(users.get("j.meyer")).isEmpty();
            assertThat(store.lookup("j.meyer")).isEmpty();
            assertThatThrownBy(() -> users.delete("j.meyer", 2))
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
            assertThat(users.replace(renamed, 0, true)).isEqualTo(1);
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
            assertThat(users.createGroup(new EditableStore.StoredGroup("staff", checks, replies, 0, null, 0)))
                    .isEqualTo(1);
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
            assertThat(users.replaceGroup(
                            new EditableStore.StoredGroup(
                                    "staff",
                                    List.of(),
                                    List.of(new AttributeItem("Tunnel-Private-Group-Id", ":=", "130")),
                                    0,
                                    null,
                                    0),
                            1))
                    .isEqualTo(2);
            assertThat(users.group("staff").orElseThrow().replies())
                    .extracting(AttributeItem::value)
                    .containsExactly("130");
            assertThat(users.get("j.meyer").orElseThrow().groups())
                    .as("its members stay")
                    .containsExactly("staff");

            users.deleteGroup("staff", 2);
            assertThat(users.group("staff")).isEmpty();
            assertThat(users.get("j.meyer").orElseThrow().groups())
                    .as("out of every user's groups")
                    .isEmpty();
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
}

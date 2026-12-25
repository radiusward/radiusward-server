/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.EditableStore;
import io.radiusward.auth.IdentityStore;
import io.radiusward.auth.IdentityStoreProvider;
import io.radiusward.auth.UserRecord;
import io.radiusward.common.config.Config;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code /users} (ADR 0083) on a real RADIUS server with a writable store: users added, changed and deleted through
 * the API log in (PAP) with the hashes it wrote; refused when disabled; a virtual server's token reads nothing.
 */
class UsersApiIT {

    private static final String TOKEN = "a-config-token-of-16";
    private static final String MARINA_TOKEN = "marina-own-token-16";
    private static final byte[] SECRET = "local-secret".getBytes(StandardCharsets.UTF_8);

    @TempDir
    Path dir;

    /** A writable store in memory, as the SQL store with writable = true behaves. */
    static final class MemoryUsers implements IdentityStore, EditableStore {

        final Map<String, StoredUser> users = new TreeMap<>();

        @Override
        public synchronized Optional<UserRecord> lookup(String name) {
            StoredUser u = users.get(name);
            return u == null
                    ? Optional.empty()
                    : Optional.of(new UserRecord(
                            name,
                            u.checks(),
                            u.replies(),
                            u.groups().stream()
                                    .map(g -> new UserRecord.Group(g, List.of(), List.of()))
                                    .toList()));
        }

        @Override
        public synchronized Page list(String query, String group, Kind kind, int limit, String after) {
            List<StoredUser> all = users.values().stream()
                    .filter(u -> query.isEmpty()
                            || u.name().contains(query)
                            || u.fullName().contains(query))
                    .filter(u -> group.isEmpty() || u.groups().contains(group))
                    .filter(u -> kind == Kind.ALL || (kind == Kind.DEVICES) == (UsersApi.mac(u.name()) != null))
                    .toList();
            List<StoredUser> from = all.stream()
                    .filter(u -> after == null || u.name().compareTo(after) > 0)
                    .toList();
            List<StoredUser> page = from.subList(0, Math.min(limit, from.size()));
            return new Page(
                    page, all.size(), from.size() > limit ? page.getLast().name() : null);
        }

        @Override
        public synchronized Optional<StoredUser> get(String name) {
            return Optional.ofNullable(users.get(name));
        }

        @Override
        public synchronized List<String> groups() {
            return users.values().stream()
                    .flatMap(u -> u.groups().stream())
                    .distinct()
                    .sorted()
                    .toList();
        }

        @Override
        public synchronized long create(StoredUser user) {
            if (users.containsKey(user.name())) {
                throw new Refused(409, "a user " + user.name() + " exists already");
            }
            users.put(user.name(), with(user, user.checks(), 1));
            return 1;
        }

        @Override
        public synchronized long replace(StoredUser user, long version, boolean keepPassword) {
            StoredUser was = users.get(user.name());
            if (was == null) {
                throw new Refused(404, "no user " + user.name());
            }
            if (was.version() != version) {
                throw new Refused(412, "changed meanwhile");
            }
            List<AttributeItem> checks = new ArrayList<>(user.checks());
            if (keepPassword) {
                was.checks().stream()
                        .filter(i -> i.attribute().endsWith("-Password"))
                        .forEach(checks::add);
            }
            users.put(user.name(), with(user, checks, version + 1));
            return version + 1;
        }

        @Override
        public synchronized void delete(String name, long version) {
            StoredUser was = users.get(name);
            if (was == null || was.version() != version) {
                throw new Refused(was == null ? 404 : 412, "no such version");
            }
            users.remove(name);
        }

        final Map<String, StoredGroup> groups = new TreeMap<>();

        @Override
        public synchronized List<StoredGroup> groupList() {
            return List.copyOf(groups.values());
        }

        @Override
        public synchronized Optional<StoredGroup> group(String name) {
            return Optional.ofNullable(groups.get(name));
        }

        @Override
        public synchronized long createGroup(StoredGroup g) {
            if (groups.containsKey(g.name())) {
                throw new Refused(409, "a group " + g.name() + " exists already");
            }
            groups.put(g.name(), new StoredGroup(g.name(), g.checks(), g.replies(), 0, null, 1));
            return 1;
        }

        @Override
        public synchronized long replaceGroup(StoredGroup g, long version) {
            StoredGroup was = groups.get(g.name());
            if (was.version() != version) {
                throw new Refused(412, "changed meanwhile");
            }
            groups.put(g.name(), new StoredGroup(g.name(), g.checks(), g.replies(), 0, null, version + 1));
            return version + 1;
        }

        @Override
        public synchronized void deleteGroup(String name, long version) {
            if (groups.get(name).version() != version) {
                throw new Refused(412, "changed meanwhile");
            }
            groups.remove(name);
        }

        private static StoredUser with(StoredUser u, List<AttributeItem> checks, long version) {
            return new StoredUser(u.name(), u.fullName(), u.groups(), checks, u.replies(), null, null, null, version);
        }

        @Override
        public void close() {}
    }

    @Test
    void usersAddedThroughTheApiLogInWithTheHashesItWrote() throws Exception {
        MemoryUsers memory = new MemoryUsers();
        Map<String, String> settings = new HashMap<>(Map.ofEntries(
                Map.entry("server.id", "1"),
                Map.entry("server.listen.host", "127.0.0.1"),
                Map.entry("server.listen.port", "0"),
                Map.entry("server.aeron.dir", dir.resolve("aeron").toString()),
                Map.entry("cluster.members", "localhost"),
                Map.entry("cluster.base.port", Integer.toString(io.radiusward.testing.Ports.freePortBase(1))),
                Map.entry("server.auth.enabled", "true"),
                Map.entry("server.auth.port", "0"),
                Map.entry("auth.stores", "staff"),
                Map.entry("auth.store.staff.type", "memory"),
                Map.entry("auth.cache.ttl", "0s"),
                Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "local-secret"),
                Map.entry("virtual-server.marina.accounting.port", "0"),
                Map.entry("virtual-server.marina.auth.port", "0"),
                Map.entry("virtual-server.marina.api.token", MARINA_TOKEN)));
        Config config = Config.of(settings);
        AuthPlugins plugins = AuthPlugins.stores(IdentityStoreProvider.of("memory", context -> memory));
        try (RadiusServer radius = RadiusServer.fromConfig(config, NasRegistry.from(config), plugins)) {
            ApiTokens tokens = ApiTokens.of("config.api.token", TOKEN, radius.virtualServers());
            com.sun.net.httpserver.HttpServer http =
                    com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            http.createContext("/users", new UsersApi(tokens, radius));
            http.start();
            try (HttpClient client = HttpClient.newHttpClient()) {
                String api = "http://127.0.0.1:" + http.getAddress().getPort() + "/users";
                assertThat(send(client, TOKEN, "GET", api + "/stores", null, null)
                                .body())
                        .isEqualTo("{\"stores\":[{\"id\":\"staff\",\"name\":\"staff\",\"writable\":true,"
                                + "\"directory\":false,\"virtualServers\":[\"default\","
                                + "\"marina\"]}]}");
                assertThat(send(client, MARINA_TOKEN, "GET", api + "/stores", null, null)
                                .statusCode())
                        .as("a virtual server's own token")
                        .isEqualTo(403);

                var bad = send(
                        client,
                        TOKEN,
                        "POST",
                        api + "/staff",
                        "{\"name\":\"bad name\",\"groups\":\"staff, staff\","
                                + "\"expiration\":\"31 Mar\",\"loginTime\":\"whenever\",\"replies\":\"Not-An-Attribute = 1\"}",
                        null);
                assertThat(bad.statusCode()).isEqualTo(422);
                assertThat(bad.body())
                        .contains("\"field\":\"name\"")
                        .contains("staff twice")
                        .contains("\"field\":\"expiration\"")
                        .contains("\"field\":\"loginTime\"")
                        .contains("Not-An-Attribute: not an attribute of the dictionary")
                        .contains("\"field\":\"password\"");

                var made = send(
                        client,
                        TOKEN,
                        "POST",
                        api + "/staff",
                        "{\"name\":\"j.meyer\",\"fullName\":\"Jonas"
                                + " Meyer\",\"groups\":\"staff, building\",\"generatePassword\":\"true\",\"expiration\":"
                                + "\"2099-03-31\",\"replies\":\"Framed-IP-Address = 10.21.14.42\\n"
                                + "Cisco-AVPair += \\\"ip:inacl#101=permit ip any any\\\"\"}",
                        null);
                assertThat(made.statusCode()).as(made.body()).isEqualTo(201);
                Matcher generated = Pattern.compile("\"password\":\"([^\"]+)\"").matcher(made.body());
                assertThat(generated.find()).as(made.body()).isTrue();
                String password = generated.group(1);
                assertThat(password).matches("[A-Za-z0-9]{4}(-[A-Za-z0-9]{4}){3}");
                EditableStore.StoredUser kept = memory.users.get("j.meyer");
                assertThat(kept.checks())
                        .extracting(AttributeItem::attribute)
                        .containsExactly("NT-Password", "Expiration");
                assertThat(kept.checks().getFirst().value())
                        .isEqualTo(PasswordHashes.nt(password))
                        .doesNotContain(password);
                assertThat(kept.checks().get(1).value()).isEqualTo("Mar 31 2099 23:59:59");
                assertThat(kept.groups()).containsExactly("staff", "building");

                int port = radius.authPort();
                assertThat(Logins.pap(port, SECRET, "j.meyer", password))
                        .as("the NT hash verifies PAP")
                        .isEqualTo(2);
                assertThat(Logins.pap(port, SECRET, "j.meyer", "wrong")).isEqualTo(3);

                var shown = send(client, TOKEN, "GET", api + "/staff/j.meyer", null, null);
                assertThat(shown.body())
                        .contains("\"fullName\":\"Jonas Meyer\",\"groups\":\"staff, building\",\"password\":\"nt\","
                                + "\"disabled\":false,\"expiration\":\"2099-03-31\"")
                        .contains("\"replies\":\"Framed-IP-Address = 10.21.14.42\\nCisco-AVPair += \\\"ip:inacl#101="
                                + "permit ip any any\\\"\"")
                        .contains("\"version\":1")
                        .doesNotContain(PasswordHashes.nt(password));

                // a check item written by hand (not one the API writes) stays through a change, shown apart
                EditableStore.StoredUser now = memory.users.get("j.meyer");
                List<AttributeItem> withHand = new ArrayList<>(now.checks());
                withHand.add(new AttributeItem("Fall-Through", ":=", "Yes"));
                memory.users.put(
                        "j.meyer",
                        new EditableStore.StoredUser(
                                now.name(),
                                now.fullName(),
                                now.groups(),
                                withHand,
                                now.replies(),
                                null,
                                null,
                                null,
                                now.version()));
                assertThat(send(client, TOKEN, "GET", api + "/staff/j.meyer", null, null)
                                .body())
                        .contains("\"otherChecks\":\"Fall-Through := Yes\"");
                // disabled, keeping the password; then a stale version is refused
                var off = send(
                        client,
                        TOKEN,
                        "PUT",
                        api + "/staff/j.meyer",
                        "{\"fullName\":\"Jonas Meyer\",\"groups\":\"staff\",\"disabled\":\"true\",\"simultaneousUse\":\"2\"}",
                        "1");
                assertThat(off.statusCode()).as(off.body()).isEqualTo(200);
                assertThat(Logins.pap(port, SECRET, "j.meyer", password))
                        .as("disabled: refused")
                        .isEqualTo(3);
                assertThat(memory.users.get("j.meyer").checks())
                        .extracting(AttributeItem::attribute)
                        .as("the password kept, the user disabled, two devices at once")
                        .containsExactlyInAnyOrder("Fall-Through", "Auth-Type", "Simultaneous-Use", "NT-Password");
                assertThat(send(client, TOKEN, "PUT", api + "/staff/j.meyer", "{\"groups\":\"staff\"}", "1")
                                .statusCode())
                        .isEqualTo(412);
                assertThat(send(client, TOKEN, "PUT", api + "/staff/j.meyer", "{}", null)
                                .statusCode())
                        .as("no If-Match")
                        .isEqualTo(428);

                // back on, with a new bcrypt password
                var on = send(
                        client,
                        TOKEN,
                        "PUT",
                        api + "/staff/j.meyer",
                        "{\"groups\":\"staff\",\"password\":" + "\"pap-only-123\",\"passwordWorksWith\":\"pap\"}",
                        "2");
                assertThat(on.statusCode()).as(on.body()).isEqualTo(200);
                assertThat(memory.users.get("j.meyer").checks())
                        .extracting(AttributeItem::attribute)
                        .containsExactlyInAnyOrder("Fall-Through", "Crypt-Password");
                assertThat(Logins.pap(port, SECRET, "j.meyer", "pap-only-123"))
                        .as("bcrypt verifies PAP")
                        .isEqualTo(2);
                assertThat(Logins.pap(port, SECRET, "j.meyer", password))
                        .as("the old one is gone")
                        .isEqualTo(3);

                var list = send(client, TOKEN, "GET", api + "/staff?q=meyer&limit=10", null, null);
                assertThat(list.body())
                        .startsWith("{\"total\":1,\"users\":[{\"name\":\"j.meyer\"")
                        .contains("\"password\":\"bcrypt\"");
                assertThat(send(client, TOKEN, "GET", api + "/stores/staff/groups", null, null)
                                .body())
                        .isEqualTo("{\"groups\":[\"staff\"]}");

                // a device: its MAC in any notation, kept as the NAS sends it; let in by MAC authentication
                var device = send(
                        client,
                        TOKEN,
                        "POST",
                        api + "/staff",
                        "{\"name\":\"AA-BB-CC-DD-EE-01\","
                                + "\"fullName\":\"printer-2f\",\"groups\":\"printers\",\"logsInWith\":\"mac\"}",
                        null);
                assertThat(device.statusCode()).as(device.body()).isEqualTo(201);
                assertThat(device.body()).contains("\"name\":\"aabbccddee01\"");
                assertThat(memory.users.get("aabbccddee01").checks())
                        .extracting(AttributeItem::value)
                        .containsExactly("Accept");
                assertThat(Logins.pap(port, SECRET, "aabbccddee01", "aabbccddee01"))
                        .as("MAC authentication")
                        .isEqualTo(2);
                assertThat(send(client, TOKEN, "GET", api + "/staff?kind=devices", null, null)
                                .body())
                        .contains("\"name\":\"aabbccddee01\",\"device\":true")
                        .doesNotContain("j.meyer");
                assertThat(send(client, TOKEN, "GET", api + "/staff?kind=people", null, null)
                                .body())
                        .doesNotContain("aabbccddee01");
                assertThat(send(
                                        client,
                                        TOKEN,
                                        "PUT",
                                        api + "/staff/aabbccddee01",
                                        "{\"fullName\":\"printer-2f\","
                                                + "\"logsInWith\":\"mac\",\"disabled\":\"true\"}",
                                        "1")
                                .statusCode())
                        .isEqualTo(200);
                assertThat(Logins.pap(port, SECRET, "aabbccddee01", "aabbccddee01"))
                        .as("blocked")
                        .isEqualTo(3);
                // a disabled device stays a device, found in any notation of its MAC
                var disabled = send(client, TOKEN, "GET", api + "/staff/AA:BB:CC:DD:EE:01", null, null);
                assertThat(disabled.statusCode()).as(disabled.body()).isEqualTo(200);
                assertThat(disabled.body())
                        .contains("\"name\":\"aabbccddee01\"")
                        .contains("\"logsInWith\":\"mac\"");
                assertThat(send(
                                        client,
                                        TOKEN,
                                        "POST",
                                        api + "/staff",
                                        "{\"name\":\"AA-BB-CC-DD-EE-01\",\"password\":\"Some-Pass-Word-1\"}",
                                        null)
                                .statusCode())
                        .as("no second entry for one MAC address")
                        .isEqualTo(409);
                assertThat(send(
                                        client,
                                        TOKEN,
                                        "PUT",
                                        api + "/staff/aa-bb-cc-dd-ee-01",
                                        "{\"fullName\":\"printer-2f\",\"logsInWith\":\"mac\"}",
                                        "2")
                                .statusCode())
                        .isEqualTo(200);
                assertThat(Logins.pap(port, SECRET, "aabbccddee01", "aabbccddee01"))
                        .as("let in again")
                        .isEqualTo(2);

                // a password login needs a password: one it has, or a new one
                assertThat(send(
                                        client,
                                        TOKEN,
                                        "POST",
                                        api + "/staff",
                                        "{\"name\":\"cert-user\",\"logsInWith\":\"certificate\"}",
                                        null)
                                .statusCode())
                        .isEqualTo(201);
                var noPassword =
                        send(client, TOKEN, "PUT", api + "/staff/cert-user", "{\"logsInWith\":\"password\"}", "1");
                assertThat(noPassword.statusCode()).isEqualTo(422);
                assertThat(noPassword.body()).contains("a password, or generatePassword: true");
                var tooLong = send(
                        client,
                        TOKEN,
                        "POST",
                        api + "/staff",
                        "{\"name\":\"long\",\"passwordWorksWith\":\"pap\",\"password\":\"" + "é".repeat(37) + "\"}",
                        null);
                assertThat(tooLong.statusCode()).as("74 bytes in 37 characters").isEqualTo(422);
                assertThat(tooLong.body()).contains("at most 72 bytes for pap");
                assertThat(send(client, TOKEN, "GET", api + "/staff?kind=Devices", null, null)
                                .statusCode())
                        .as("an unknown kind is refused, not read as all")
                        .isEqualTo(422);
                assertThat(send(
                                        client,
                                        TOKEN,
                                        "POST",
                                        api + "/staff",
                                        "{\"name\":\"not-a-mac\",\"logsInWith\":" + "\"mac\"}",
                                        null)
                                .body())
                        .contains("a MAC address, in any notation");
                assertThat(UsersApi.mac("aa:bb:cc:dd:ee:01", "AA-BB-CC-DD-EE-FF"))
                        .isEqualTo("AA-BB-CC-DD-EE-01");
                assertThat(UsersApi.mac("AABBCCDDEE01", "aabb.ccdd.eeff")).isEqualTo("aabb.ccdd.ee01");
                assertThat(UsersApi.mac("printer-2f", "aa:bb:cc:dd:ee:ff"))
                        .as("a name that is no MAC address stays as it is")
                        .isEqualTo("printer-2f");

                // groups: the VLAN's three attributes, conditions, every problem at once, versions
                var badGroup = send(
                        client,
                        TOKEN,
                        "POST",
                        api + "/groups/staff",
                        "{\"name\":\"vpn\",\"vlan\":\"5000\","
                                + "\"onlyWhen\":\"NAS-Port-Type := Virtual\",\"replies\":\"Session-Timeout = 60\","
                                + "\"sessionTimeout\":\"8h\"}",
                        null);
                assertThat(badGroup.statusCode()).isEqualTo(422);
                assertThat(badGroup.body())
                        .contains("a VLAN from 1 to 4094")
                        .contains("a condition compares")
                        .contains("set by the VLAN and session time fields")
                        .contains("\"field\":\"sessionTimeout\"");
                var group = send(
                        client,
                        TOKEN,
                        "POST",
                        api + "/groups/staff",
                        "{\"name\":\"vpn\",\"vlan\":\"130\","
                                + "\"sessionTimeout\":\"43200\",\"poolName\":\"vpn\",\"onlyWhen\":\"NAS-Port-Type =="
                                + " Virtual\",\"replies\":\"Cisco-AVPair += \\\"ip:inacl#101=permit ip any any\\\"\"}",
                        null);
                assertThat(group.statusCode()).as(group.body()).isEqualTo(201);
                assertThat(memory.groups.get("vpn").replies())
                        .extracting(AttributeItem::attribute)
                        .containsExactly(
                                "Tunnel-Type",
                                "Tunnel-Medium-Type",
                                "Tunnel-Private-Group-Id",
                                "Session-Timeout",
                                "Cisco-AVPair");
                assertThat(memory.groups.get("vpn").checks())
                        .extracting(AttributeItem::attribute)
                        .containsExactly("Pool-Name", "NAS-Port-Type");
                assertThat(send(client, TOKEN, "GET", api + "/groups/staff/vpn", null, null)
                                .body())
                        .isEqualTo("{\"name\":\"vpn\",\"vlan\":\"130\",\"poolName\":\"vpn\",\"sessionTimeout\":"
                                + "\"43200\",\"onlyWhen\":\"NAS-Port-Type == Virtual\",\"replies\":\"Cisco-AVPair +="
                                + " \\\"ip:inacl#101=permit ip any any\\\"\",\"members\":0,\"version\":1}");
                assertThat(send(client, TOKEN, "PUT", api + "/groups/staff/vpn", "{\"vlan\":\"131\"}", "1")
                                .statusCode())
                        .isEqualTo(200);
                assertThat(send(client, TOKEN, "PUT", api + "/groups/staff/vpn", "{}", "1")
                                .statusCode())
                        .isEqualTo(412);
                assertThat(send(client, TOKEN, "GET", api + "/groups/staff", null, null)
                                .body())
                        .startsWith("{\"groups\":[{\"name\":\"vpn\",\"vlan\":\"131\"");
                assertThat(send(client, TOKEN, "DELETE", api + "/groups/staff/vpn", null, "2")
                                .statusCode())
                        .isEqualTo(204);
                assertThat(memory.groups).isEmpty();

                assertThat(send(client, TOKEN, "DELETE", api + "/staff/j.meyer", null, "3")
                                .statusCode())
                        .isEqualTo(204);
                assertThat(memory.users).as("the device stays").containsOnlyKeys("aabbccddee01", "cert-user");
                assertThat(send(client, TOKEN, "GET", api + "/nowhere", null, null)
                                .statusCode())
                        .isEqualTo(404);
            } finally {
                http.stop(0);
            }
        }
    }

    /** A directory in memory, read-only: alice and bob, with a password, alice in Staff. */
    static final class MemoryDirectory implements IdentityStore, io.radiusward.auth.SearchableStore {

        @Override
        public Optional<UserRecord> lookup(String name) {
            return name.equals("alice") || name.equals("bob")
                    ? Optional.of(new UserRecord(
                            name, List.of(new AttributeItem("Cleartext-Password", ":=", "pw")), List.of(), List.of()))
                    : Optional.empty();
        }

        @Override
        public Result search(String query, int limit) {
            List<Found> all = List.of(
                    new Found(
                            "alice",
                            "Alice Archer",
                            "alice@corp.test",
                            "CN=alice,CN=Users,DC=corp,DC=test",
                            List.of("Staff"),
                            true),
                    new Found(
                            "bob", "Bob Baker", "bob@corp.test", "CN=bob,CN=Users,DC=corp,DC=test", List.of(), false));
            List<Found> hits =
                    all.stream().filter(f -> f.name().contains(query)).toList();
            return new Result(hits.subList(0, Math.min(limit, hits.size())), hits.size() > limit);
        }

        @Override
        public Optional<Found> describe(String name) {
            return search(name, 10).found().stream()
                    .filter(f -> f.name().equals(name))
                    .findFirst();
        }

        @Override
        public void close() {}
    }

    @Test
    void aDirectorysUsersAreFoundAndBlockedHereThroughTheStoreAskedBeforeIt() throws Exception {
        MemoryUsers memory = new MemoryUsers();
        Map<String, String> settings = new HashMap<>(Map.ofEntries(
                Map.entry("server.id", "1"),
                Map.entry("server.listen.host", "127.0.0.1"),
                Map.entry("server.listen.port", "0"),
                Map.entry("server.aeron.dir", dir.resolve("aeron").toString()),
                Map.entry("cluster.members", "localhost"),
                Map.entry("cluster.base.port", Integer.toString(io.radiusward.testing.Ports.freePortBase(1))),
                Map.entry("server.auth.enabled", "true"),
                Map.entry("server.auth.port", "0"),
                Map.entry("auth.stores", "staff, ad"),
                Map.entry("auth.store.staff.type", "memory"),
                Map.entry("auth.store.ad.type", "directory"),
                Map.entry("auth.cache.ttl", "0s"),
                Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", "local-secret")));
        Config config = Config.of(settings);
        AuthPlugins plugins = AuthPlugins.stores(
                IdentityStoreProvider.of("memory", context -> memory),
                IdentityStoreProvider.of("directory", context -> new MemoryDirectory()));
        try (RadiusServer radius = RadiusServer.fromConfig(config, NasRegistry.from(config), plugins)) {
            ApiTokens tokens = ApiTokens.of("config.api.token", TOKEN, radius.virtualServers());
            com.sun.net.httpserver.HttpServer http =
                    com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
            http.createContext("/users", new UsersApi(tokens, radius));
            http.start();
            try (HttpClient client = HttpClient.newHttpClient()) {
                String api = "http://127.0.0.1:" + http.getAddress().getPort() + "/users";
                assertThat(send(client, TOKEN, "GET", api + "/stores", null, null)
                                .body())
                        .contains("{\"id\":\"ad\",\"name\":\"ad\",\"writable\":false,\"directory\":true,"
                                + "\"blockIn\":\"staff\",\"virtualServers\":[\"default\"]}");
                assertThat(send(client, TOKEN, "GET", api + "/directory/ad?q=ali", null, null)
                                .body())
                        .isEqualTo("{\"more\":false,\"users\":[{\"name\":\"alice\",\"fullName\":\"Alice Archer\","
                                + "\"principal\":\"alice@corp.test\",\"dn\":\"CN=alice,CN=Users,DC=corp,DC=test\","
                                + "\"groups\":\"Staff\",\"enabled\":true}]}");
                assertThat(send(client, TOKEN, "GET", api + "/directory/ad?limit=1", null, null)
                                .body())
                        .contains("\"more\":true");
                assertThat(send(client, TOKEN, "GET", api + "/directory/ad/bob", null, null)
                                .body())
                        .contains("\"enabled\":false");
                assertThat(send(client, TOKEN, "GET", api + "/directory/staff", null, null)
                                .statusCode())
                        .as("a writable store is no directory")
                        .isEqualTo(404);
                assertThat(send(client, TOKEN, "POST", api + "/ad", "{\"name\":\"x\"}", null)
                                .statusCode())
                        .as("a directory is not written")
                        .isEqualTo(404);

                int port = radius.authPort();
                assertThat(Logins.pap(port, SECRET, "alice", "pw"))
                        .as("the directory lets her in")
                        .isEqualTo(2);
                // Block here: an entry refusing her in the store asked first
                var block = send(
                        client,
                        TOKEN,
                        "POST",
                        api + "/staff",
                        "{\"name\":\"alice\",\"fullName\":"
                                + "\"Alice Archer\",\"logsInWith\":\"certificate\",\"disabled\":\"true\"}",
                        null);
                assertThat(block.statusCode()).as(block.body()).isEqualTo(201);
                assertThat(Logins.pap(port, SECRET, "alice", "pw"))
                        .as("refused here")
                        .isEqualTo(3);
                assertThat(send(client, TOKEN, "DELETE", api + "/staff/alice", null, "1")
                                .statusCode())
                        .isEqualTo(204);
                assertThat(Logins.pap(port, SECRET, "alice", "pw"))
                        .as("unblocked")
                        .isEqualTo(2);
            } finally {
                http.stop(0);
            }
        }
    }

    private static HttpResponse<String> send(
            HttpClient client, String token, String method, String url, String body, String version) throws Exception {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(url))
                .header("Authorization", "Bearer " + token)
                .method(
                        method,
                        body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        if (version != null) {
            b.header("If-Match", version);
        }
        return client.send(b.build(), HttpResponse.BodyHandlers.ofString());
    }
}

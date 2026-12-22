/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.radiusward.client.RadiusClient;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.Await;
import io.radiusward.testing.Postgres;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The devices behind a catch-all (ADR 0077) end to end: logins from access points behind one address, told apart by
 * the MAC in Called-Station-Id, listed by {@code /nas-clients/{name}/devices} with what each sent and was answered,
 * written to the configuration database and added up with another server's, and during a rotation with the secret
 * each one sends.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
class NasDevicesIT {

    private static final String TOKEN = "a-config-token-of-16";
    private static final String MARINA_TOKEN = "marina-own-token-16";

    @TempDir
    Path dir;

    private static Postgres postgres;

    @BeforeAll
    static void database() {
        postgres = Postgres.start();
    }

    @AfterEach
    void emptied() throws Exception {
        try (Connection c = postgres.connect();
                java.sql.Statement st = c.createStatement()) {
            st.execute("DROP SCHEMA IF EXISTS radiusward_config CASCADE");
        }
    }

    @AfterAll
    static void stop() {
        if (postgres != null) {
            postgres.close();
        }
    }

    @Test
    void theAccessPointsBehindACatchAllAreListedByMacWithTheSecretEachSends() throws Exception {
        run((client, root, radius, db) -> {
            String devices = root + "/nas-clients/harbour-catch-all/devices";

            var vs = send(
                    client,
                    TOKEN,
                    "POST",
                    root + "/virtual-servers",
                    "{\"name\": \"harbour\", \"settings\": {\"accounting.port\": 0, \"auth.port\": 0,"
                            + " \"catch-all.address\": \"127.0.0.0/8\","
                            + " \"catch-all.identity\": \"called-station-id\"}}");
            assertThat(vs.statusCode()).as(vs.body()).isEqualTo(201);
            String secret = field(vs.body(), "secret");
            int harbour = radius.authPort("harbour");

            assertThat(login(harbour, secret, "A4-83-E7-00-11-22:Harbour-Guest", "arctangent"))
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(login(harbour, secret, "a4:83:e7:00:11:22", "wrong"))
                    .as("the same AP in another notation")
                    .isEqualTo(RadiusCode.ACCESS_REJECT);
            assertThat(login(harbour, secret, "f0-9f-c2-41-7a-03:Harbour-Guest", "arctangent"))
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(login(harbour, "not-its-secret", "dc-a6-32-9e-11-fe:Harbour-Guest", "arctangent"))
                    .as("a sender without the secret is answered nothing")
                    .isEqualTo(-1);

            var listed = get(client, TOKEN, devices);
            assertThat(listed.statusCode()).as(listed.body()).isEqualTo(200);
            assertThat(listed.body())
                    .contains("{\"mac\":\"a4:83:e7:00:11:22\",\"state\":\"new\",\"name\":\"\",\"firstSeen\":\"")
                    .contains("\"lastFrom\":\"127.0.0.1\",\"access\":2,\"accounting\":0,\"accepted\":1,"
                            + "\"rejected\":1,\"refused\":0}")
                    .contains("\"mac\":\"f0:9f:c2:41:7a:03\"")
                    .as("only verified requests list a device")
                    .doesNotContain("dc:a6:32:9e:11:fe")
                    .as("no rotation: no secret per device")
                    .doesNotContain("\"secret\"")
                    .contains("\"counts\":{\"blocked\":0,\"new\":2,\"registered\":0,\"silent\":0}")
                    .contains("\"max\":4096,\"notListed\":0");
            assertThat(get(client, TOKEN, devices + "?state=bogus").statusCode())
                    .as("a state there is none of: said, not an empty list")
                    .isEqualTo(400);
            assertThat(get(client, TOKEN, devices + "?state=new").body()).contains("f0:9f:c2:41:7a:03");
            assertThat(get(client, TOKEN, devices + "?q=F0-9F").body())
                    .as("found by part of its MAC, in any notation")
                    .contains("f0:9f:c2:41:7a:03")
                    .doesNotContain("a4:83:e7:00:11:22");
            var local = get(client, TOKEN, root + "/nas-clients/local/devices");
            assertThat(local.statusCode()).as("an entry known by its address").isEqualTo(409);
            assertThat(local.body()).contains("does not tell its devices apart by MAC");
            assertThat(get(client, MARINA_TOKEN, devices).statusCode())
                    .as("another virtual server's devices are as unknown as none")
                    .isEqualTo(404);

            // written by this server, added up with another's
            Await.until(Duration.ofSeconds(10), "the devices written", () -> {
                try (Connection c = postgres.connect();
                        var rs = c.createStatement()
                                .executeQuery("SELECT access FROM radiusward_config.nas_device_activity"
                                        + " WHERE server_id = 1 AND mac = 'a483e7001122'")) {
                    return rs.next() && rs.getLong(1) == 2;
                } catch (java.sql.SQLException ex) {
                    return false;
                }
            });
            try (Connection c = postgres.connect()) {
                c.createStatement()
                        .executeUpdate("INSERT INTO radiusward_config.nas_device_activity (server_id, nas, mac,"
                                + " first_seen, last_seen, last_from, access, accounting, accepted, rejected)"
                                + " VALUES (2, 'harbour-catch-all', 'a483e7001122', now() - interval '1 day',"
                                + " now() - interval '1 hour', '81.2.69.161', 5, 7, 4, 1)");
            }
            assertThat(get(client, TOKEN, devices).body())
                    .as("server 2's counts added; this server's later request is the last one")
                    .contains("\"lastFrom\":\"127.0.0.1\",\"access\":7,\"accounting\":7,\"accepted\":5,"
                            + "\"rejected\":2,\"refused\":0}");
            NasDevices restarted = new NasDevices();
            restarted.restore(db.deviceRows("harbour-catch-all").stream()
                    .filter(r -> r.serverId() == 1)
                    .toList());
            assertThat(restarted.rows(1))
                    .as("a server that starts again goes on from what it wrote")
                    .anySatisfy(r -> assertThat(r.access()).isEqualTo(2));

            assertThat(login(harbour, secret, "18-e8-29-5d-0b-41:Harbour-Guest", "arctangent"))
                    .as("heard from before the rotation only")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);

            // a rotation: each AP heard from since says which secret it sends
            var rotated = send(
                    client, TOKEN, "POST", root + "/virtual-servers/harbour/secret/rotate", "{\"overlap\": \"24h\"}");
            assertThat(rotated.statusCode()).as(rotated.body()).isEqualTo(200);
            String newSecret = field(rotated.body(), "secret");
            Await.until(Duration.ofSeconds(10), "the rotation applied", () -> {
                try {
                    return get(client, TOKEN, devices).body().contains("\"rotation\":{\"since\":");
                } catch (Exception e) {
                    return false;
                }
            });
            assertThat(login(harbour, newSecret, "f0-9f-c2-41-7a-03:Harbour-Guest", "arctangent"))
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(login(harbour, secret, "a4-83-e7-00-11-22:Harbour-Guest", "arctangent"))
                    .as("still on the previous secret: accepted during the overlap")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            String during = get(client, TOKEN, devices).body();
            assertThat(during)
                    .containsPattern("\"mac\":\"f0:9f:c2:41:7a:03\"[^}]*\"secret\":\"current\"}")
                    .containsPattern("\"mac\":\"a4:83:e7:00:11:22\"[^}]*\"secret\":\"previous\"}")
                    .as("not heard from since the rotation: which secret it will send is not known")
                    .containsPattern("\"mac\":\"18:e8:29:5d:0b:41\"[^}]*\"refused\":0}");
            assertThat(login(harbour, newSecret, "18-e8-29-5d-0b-41:Harbour-Guest", "arctangent"))
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(get(client, TOKEN, devices).body())
                    .as("the current secret right after a device on the previous one: said of each its own")
                    .containsPattern("\"mac\":\"18:e8:29:5d:0b:41\"[^}]*\"secret\":\"current\"}")
                    .containsPattern("\"mac\":\"a4:83:e7:00:11:22\"[^}]*\"secret\":\"previous\"}");

            // a device not heard from for 30 days is removed by the next write
            try (Connection c = postgres.connect()) {
                c.createStatement()
                        .executeUpdate("INSERT INTO radiusward_config.nas_device_activity (server_id, nas, mac,"
                                + " first_seen, last_seen) VALUES (2, 'harbour-catch-all', 'ffffffffff01',"
                                + " now() - interval '40 days', now() - interval '31 days')");
            }
            Await.until(Duration.ofSeconds(10), "the old device removed", () -> {
                try (Connection c = postgres.connect();
                        var rs = c.createStatement()
                                .executeQuery("SELECT count(*) FROM radiusward_config.nas_device_activity"
                                        + " WHERE mac = 'ffffffffff01'")) {
                    return rs.next() && rs.getLong(1) == 0;
                } catch (java.sql.SQLException ex) {
                    return false;
                }
            });

            // the virtual server deleted: its catch-all and its devices are gone
            var harbourNow = get(client, TOKEN, root + "/virtual-servers/harbour");
            String version = harbourNow.headers().firstValue("ETag").orElseThrow();
            var deleted = send(client, TOKEN, "DELETE", root + "/virtual-servers/harbour", null, version);
            assertThat(deleted.statusCode()).as(deleted.body()).isEqualTo(204);
            Await.until(Duration.ofSeconds(10), "the catch-all gone", () -> {
                try {
                    return get(client, TOKEN, devices).statusCode() == 404;
                } catch (Exception e) {
                    return false;
                }
            });
            assertThat(radius.virtualServerStats().nas().devices().rows(1))
                    .as("forgotten by this server")
                    .noneMatch(r -> r.nas().equals("harbour-catch-all"));
        });
    }

    @Test
    void aServerThatStartsAgainGoesOnCountingFromWhatItWrote() throws Exception {
        String[] secret = {null};
        java.util.function.LongSupplier written = () -> {
            try (Connection c = postgres.connect();
                    var rs = c.createStatement()
                            .executeQuery("SELECT access FROM radiusward_config.nas_device_activity"
                                    + " WHERE server_id = 1 AND mac = 'a483e7001122'")) {
                return rs.next() ? rs.getLong(1) : -1;
            } catch (java.sql.SQLException e) {
                return -1;
            }
        };
        run((client, root, radius, db) -> {
            var vs = send(
                    client,
                    TOKEN,
                    "POST",
                    root + "/virtual-servers",
                    "{\"name\": \"harbour\", \"settings\": {\"accounting.port\": 0, \"auth.port\": 0,"
                            + " \"catch-all.address\": \"127.0.0.0/8\","
                            + " \"catch-all.identity\": \"called-station-id\"}}");
            assertThat(vs.statusCode()).as(vs.body()).isEqualTo(201);
            secret[0] = field(vs.body(), "secret");
            assertThat(login(radius.authPort("harbour"), secret[0], "A4-83-E7-00-11-22:Harbour-Guest", "arctangent"))
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            Await.until(Duration.ofSeconds(10), "the first request written", () -> written.getAsLong() == 1);
        });
        run((client, root, radius, db) -> { // the same server started again, its virtual server from the database
            Await.until(Duration.ofSeconds(10), "harbour's port open", () -> radius.authPort("harbour") > 0);
            assertThat(login(radius.authPort("harbour"), secret[0], "A4-83-E7-00-11-22:Harbour-Guest", "arctangent"))
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            Await.until(Duration.ofSeconds(10), "the second request written", () -> written.getAsLong() == 2);
            Thread.sleep(600); // a few more writes
            assertThat(written.getAsLong())
                    .as("restored, then counted once: not started from zero, not added twice")
                    .isEqualTo(2);
        });
    }

    @Test
    void registeredDevicesAreAnsweredBlockedOnesAndWhereRefusedUnknownOnesAreNot() throws Exception {
        run((client, root, radius, db) -> {
            String devices = root + "/nas-clients/pier-catch-all/devices";
            var vs = send(
                    client,
                    TOKEN,
                    "POST",
                    root + "/virtual-servers",
                    "{\"name\": \"pier\", \"settings\": {\"accounting.port\": 0, \"auth.port\": 0,"
                            + " \"catch-all.address\": \"127.0.0.0/8\", \"catch-all.identity\": \"called-station-id\","
                            + " \"catch-all.unknown\": \"refuse\"}}");
            assertThat(vs.statusCode()).as(vs.body()).isEqualTo(201);
            String secret = field(vs.body(), "secret");
            int pier = radius.authPort("pier");
            String lobby = "A4-83-E7-00-11-22:Pier-Guest";
            String cafe = "f0-9f-c2-41-7a-03:Pier-Guest";

            assertThat(login(pier, secret, lobby, "arctangent"))
                    .as("not registered, and unknown devices are refused: no answer")
                    .isEqualTo(-1);
            String listed = get(client, TOKEN, devices).body();
            assertThat(listed)
                    .as("listed, so it can be registered: verified, then refused")
                    .contains("\"unknown\":\"refuse\"")
                    .containsPattern("\"mac\":\"a4:83:e7:00:11:22\",\"state\":\"new\"[^}]*\"refused\":1}");
            assertThat(get(client, TOKEN, devices + "?state=new").body()).contains("a4:83:e7:00:11:22");
            assertThat(get(client, TOKEN, devices + "?state=registered").body()).doesNotContain("a4:83:e7:00:11:22");

            var registered = send(client, TOKEN, "PUT", devices + "/a4:83:e7:00:11:22", "{\"name\": \"lobby-ap-1\"}");
            assertThat(registered.statusCode()).as(registered.body()).isEqualTo(200);
            assertThat(registered.body()).contains("\"state\":\"registered\",\"name\":\"lobby-ap-1\"");
            assertThat(login(pier, secret, lobby, "arctangent"))
                    .as("registered: applied on this server at once")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);

            var imported = send(
                    client,
                    TOKEN,
                    "POST",
                    devices,
                    "{\"devices\": {\"F09F.C241.7A03\": {\"name\": \"cafe-ap\", \"state\": \"blocked\"},"
                            + " \"18e8295d0b41\": {\"name\": \"terrace-ap\"}}}");
            assertThat(imported.statusCode()).as(imported.body()).isEqualTo(200);
            assertThat(login(pier, secret, cafe, "arctangent"))
                    .as("blocked: no answer")
                    .isEqualTo(-1);
            String now = get(client, TOKEN, devices).body();
            assertThat(now)
                    .contains("\"counts\":{\"blocked\":1,\"new\":0,\"registered\":2,\"silent\":0}")
                    .as("registered, never heard from: listed by its registration")
                    .contains("{\"mac\":\"18:e8:29:5d:0b:41\",\"state\":\"registered\",\"name\":\"terrace-ap\"}");
            assertThat(get(client, TOKEN, devices + "?q=cafe").body())
                    .as("cafe is hex too, yet found by its name: its MAC has no cafe in it")
                    .contains("cafe-ap")
                    .doesNotContain("lobby-ap-1");

            // another server's device, silent for two hours
            try (Connection c = postgres.connect()) {
                c.createStatement()
                        .executeUpdate("INSERT INTO radiusward_config.nas_device_activity (server_id, nas, mac,"
                                + " first_seen, last_seen, access) VALUES (2, 'pier-catch-all', '0a0b0c0d0e0f',"
                                + " now() - interval '1 day', now() - interval '2 hours', 3)");
            }
            assertThat(get(client, TOKEN, devices).body())
                    .contains("\"counts\":{\"blocked\":1,\"new\":1,\"registered\":2,\"silent\":1}");
            assertThat(get(client, TOKEN, devices + "?state=silent").body())
                    .contains("0a:0b:0c:0d:0e:0f")
                    .doesNotContain("cafe-ap");
            try (Connection c = postgres.connect()) {
                c.createStatement()
                        .executeUpdate("DELETE FROM radiusward_config.nas_device_activity WHERE mac = '0a0b0c0d0e0f'");
            }

            assertThat(get(client, TOKEN, devices + "?state=blocked").body())
                    .contains("cafe-ap")
                    .doesNotContain("lobby-ap-1");
            assertThat(get(client, TOKEN, devices + "?q=terrace").body())
                    .as("found by name")
                    .contains("terrace-ap")
                    .doesNotContain("cafe-ap");
            try (Connection c = postgres.connect();
                    var rs = c.createStatement()
                            .executeQuery(
                                    "SELECT changed_by FROM radiusward_config.nas_device WHERE mac = 'f09fc2417a03'")) {
                assertThat(rs.next()).isTrue();
                assertThat(rs.getString(1)).isEqualTo("config.api.token");
            }

            var bad = send(
                    client,
                    TOKEN,
                    "POST",
                    devices,
                    "{\"devices\": {\"nope\": {}, \"a483e7001122\": {\"state\": \"gone\"}}}");
            assertThat(bad.statusCode()).isEqualTo(422);
            assertThat(bad.body()).contains("devices.nope.mac").contains("devices.a483e7001122.state");
            assertThat(send(
                                    client,
                                    TOKEN,
                                    "POST",
                                    devices,
                                    "{\"devices\": {\"a483e7001122\": {}," + " \"a4:83:e7:00:11:22\": {}}}")
                            .statusCode())
                    .as("the same MAC twice")
                    .isEqualTo(422);
            var tooLong =
                    send(client, TOKEN, "PUT", devices + "/a483e7001122", "{\"name\": \"" + "x".repeat(65) + "\"}");
            assertThat(tooLong.statusCode()).isEqualTo(422);
            assertThat(tooLong.body()).contains("\"field\":\"name\"");
            assertThat(send(client, TOKEN, "PUT", devices + "/a483e7001122", "{\"name\": \"bell\\u0007\"}")
                            .statusCode())
                    .as("a control character in the name")
                    .isEqualTo(422);
            assertThat(send(client, TOKEN, "PUT", devices + "/a483e7001122", "{\"name\": \"" + "x".repeat(64) + "\"}")
                            .statusCode())
                    .as("64 characters: the longest name")
                    .isEqualTo(200);
            assertThat(send(client, TOKEN, "POST", devices, "{\"devices\": {}}").statusCode())
                    .as("an empty import")
                    .isEqualTo(422);
            var shortMac = send(client, TOKEN, "PUT", devices + "/a4:83:e7:00:11", "{}");
            assertThat(shortMac.statusCode()).as("eleven hex digits").isEqualTo(422);
            assertThat(shortMac.body()).contains("\"field\":\"mac\"");
            assertThat(send(client, TOKEN, "PUT", devices + "/not-a-mac", "{}").statusCode())
                    .as("no MAC in the path at all")
                    .isEqualTo(405);
            assertThat(send(client, TOKEN, "PUT", root + "/nas-clients/nowhere/devices/a483e7001122", "{}")
                            .statusCode())
                    .as("no such entry")
                    .isEqualTo(404);
            assertThat(send(client, MARINA_TOKEN, "PUT", devices + "/a483e7001122", "{}")
                            .statusCode())
                    .as("a virtual server's own token writes nothing")
                    .isEqualTo(403);
            assertThat(send(client, TOKEN, "PUT", root + "/nas-clients/local/devices/a483e7001122", "{}")
                            .statusCode())
                    .as("an entry known by its address has no devices")
                    .isEqualTo(409);

            // unblocked and renamed
            var unblocked = send(
                    client,
                    TOKEN,
                    "PUT",
                    devices + "/f0:9f:c2:41:7a:03",
                    "{\"name\": \"cafe-ap-2\", \"state\": \"registered\"}");
            assertThat(unblocked.statusCode()).isEqualTo(200);
            assertThat(login(pier, secret, cafe, "arctangent"))
                    .as("unblocked: answered again")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(get(client, TOKEN, devices).body())
                    .containsPattern("\"mac\":\"f0:9f:c2:41:7a:03\",\"state\":\"registered\",\"name\":\"cafe-ap-2\"");

            // registered by another server, straight into the database: taken at this server's next poll
            String kiosk = "70-a7-41-3c-9e-20:Pier-Guest";
            assertThat(login(pier, secret, kiosk, "arctangent")).isEqualTo(-1);
            try (Connection c = postgres.connect()) {
                c.createStatement()
                        .executeUpdate("INSERT INTO radiusward_config.nas_device (nas, mac, name, state, changed_by)"
                                + " VALUES ('pier-catch-all', '70a7413c9e20', 'kiosk-ap', 'registered', 'server 2')");
            }
            Await.until(
                    Duration.ofSeconds(10),
                    "the kiosk registered by the poll",
                    () -> login(pier, secret, kiosk, "arctangent") == RadiusCode.ACCESS_ACCEPT);

            assertThat(send(client, TOKEN, "DELETE", devices + "/a4-83-e7-00-11-22", null)
                            .statusCode())
                    .isEqualTo(204);
            assertThat(login(pier, secret, lobby, "arctangent"))
                    .as("unregistered: refused again")
                    .isEqualTo(-1);
            assertThat(send(client, TOKEN, "DELETE", devices + "/a4-83-e7-00-11-22", null)
                            .statusCode())
                    .isEqualTo(404);

            // the database away: a write says so, a read falls back to the registrations last read
            try (Connection c = postgres.connect()) {
                c.createStatement().execute("ALTER TABLE radiusward_config.nas_device RENAME TO nas_device_away");
            }
            try {
                var unwritable = send(client, TOKEN, "PUT", devices + "/a483e7001122", "{\"name\": \"lobby\"}");
                assertThat(unwritable.statusCode()).as(unwritable.body()).isEqualTo(503);
                assertThat(get(client, TOKEN, devices).body())
                        .as("still listed as registered, not as new")
                        .containsPattern(
                                "\"mac\":\"70:a7:41:3c:9e:20\",\"state\":\"registered\",\"name\":\"kiosk-ap\"");
            } finally {
                try (Connection c = postgres.connect()) {
                    c.createStatement().execute("ALTER TABLE radiusward_config.nas_device_away RENAME TO nas_device");
                }
            }
        });
    }

    @Test
    void eachDevicesGuestsAreItsOpenSessionsInTheSinksDatabase() throws Exception {
        try (Connection c = postgres.connect()) { // the sink's table, as far as the count reads it
            c.createStatement()
                    .execute("CREATE TABLE IF NOT EXISTS public.accounting_session (nas_device text,"
                            + " virtual_server text DEFAULT 'default', stopped_at timestamptz)");
            c.createStatement().execute("TRUNCATE public.accounting_session");
            c.createStatement()
                    .execute("INSERT INTO public.accounting_session (nas_device, virtual_server, stopped_at) VALUES"
                            + " ('a483e7001122', 'dock', NULL), ('a483e7001122', 'dock', NULL),"
                            + " ('a483e7001122', 'dock', now()), ('a483e7001122', 'other', NULL),"
                            + " ('18e8295d0b41', 'dock', NULL)");
        }
        run(
                Map.of(
                        "server.sessions.sql.url", postgres.url(),
                        "server.sessions.sql.user", postgres.user(),
                        "server.sessions.sql.password", postgres.password()),
                (client, root, radius, db) -> {
                    String devices = root + "/nas-clients/dock-catch-all/devices";
                    var vs = send(
                            client,
                            TOKEN,
                            "POST",
                            root + "/virtual-servers",
                            "{\"name\": \"dock\", \"settings\": {\"accounting.port\": 0, \"auth.port\": 0,"
                                    + " \"catch-all.address\": \"127.0.0.0/8\","
                                    + " \"catch-all.identity\": \"called-station-id\"}}");
                    assertThat(vs.statusCode()).as(vs.body()).isEqualTo(201);
                    String secret = field(vs.body(), "secret");
                    int dock = radius.authPort("dock");
                    assertThat(login(dock, secret, "A4-83-E7-00-11-22:Dock", "arctangent"))
                            .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                    assertThat(login(dock, secret, "f0-9f-c2-41-7a-03:Dock", "arctangent"))
                            .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                    assertThat(send(client, TOKEN, "PUT", devices + "/18e8295d0b41", "{\"name\": \"terrace-ap\"}")
                                    .statusCode())
                            .isEqualTo(200);
                    String listed = get(client, TOKEN, devices).body();
                    assertThat(listed)
                            .as("open sessions of dock only; a stopped one and another virtual server's left out")
                            .containsPattern("\"mac\":\"a4:83:e7:00:11:22\"[^}]*\"guests\":2}")
                            .containsPattern("\"mac\":\"f0:9f:c2:41:7a:03\"[^}]*\"guests\":0}")
                            .as("registered, not heard by this server, sessions open")
                            .contains("{\"mac\":\"18:e8:29:5d:0b:41\",\"state\":\"registered\",\"name\":"
                                    + "\"terrace-ap\",\"guests\":1}")
                            .doesNotContain("guestsProblem");
                });
        run(Map.of("server.sessions.sql.url", "jdbc:postgresql://127.0.0.1:1/nowhere"), (client, root, radius, db) -> {
            var vs = send(
                    client,
                    TOKEN,
                    "POST",
                    root + "/virtual-servers",
                    "{\"name\": \"quay\", \"settings\": {\"accounting.port\": 0, \"auth.port\": 0,"
                            + " \"catch-all.address\": \"127.0.0.0/8\", \"catch-all.identity\": \"called-station-id\"}}");
            assertThat(vs.statusCode()).as(vs.body()).isEqualTo(201);
            var listed = get(client, TOKEN, root + "/nas-clients/quay-catch-all/devices");
            assertThat(listed.statusCode())
                    .as("the devices without their guests")
                    .isEqualTo(200);
            assertThat(listed.body())
                    .contains("\"guestsProblem\":\"not counted: the sessions' database cannot be read");
        });
    }

    @Test
    void devicesBehindAnEntryOverTcpAreListedAndRefusedAsOverUdp() throws Exception {
        String entrySecret = "lobby-secret-16ch";
        run(
                Map.of(
                        "radius.tcp.enabled", "true",
                        "radius.tcp.auth.port", "0",
                        "radius.tcp.acct.port", "0",
                        "nas.lobby.address", "127.0.0.1",
                        "nas.lobby.secret", entrySecret,
                        "nas.lobby.tcp", "true",
                        "nas.lobby.identity", "called-station-id",
                        "nas.lobby.devices.unknown", "refuse"),
                (client, root, radius, db) -> {
                    String devices = root + "/nas-clients/lobby/devices";
                    int tcp = radius.tcpPort(true);
                    assertThat(tcpLogin(tcp, entrySecret, "a4-83-e7-00-11-22:Lobby"))
                            .as("not registered")
                            .isEqualTo(-1);
                    assertThat(send(client, TOKEN, "PUT", devices + "/a483e7001122", "{\"name\": \"lobby-ap-1\"}")
                                    .statusCode())
                            .isEqualTo(200);
                    assertThat(tcpLogin(tcp, entrySecret, "a4-83-e7-00-11-22:Lobby"))
                            .as("registered: answered over TCP")
                            .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                    assertThat(get(client, TOKEN, devices).body())
                            .containsPattern("\"mac\":\"a4:83:e7:00:11:22\",\"state\":\"registered\"[^}]*"
                                    + "\"access\":2,\"accounting\":0,\"accepted\":1,\"rejected\":0,\"refused\":1}");
                });
    }

    /** The code of the answer to a PAP login over TCP from the device with {@code called}; -1 when none comes. */
    private static int tcpLogin(int port, String secret, String called) {
        try (RadiusClient client = RadiusClient.tcp("127.0.0.1", port, secret)
                .timeout(Duration.ofMillis(1_500))
                .retries(0)) {
            return client.send(client.accessRequest()
                            .messageAuthenticator()
                            .attribute(1, "nemo")
                            .password("arctangent")
                            .attribute(30, called))
                    .map(io.radiusward.client.Response::code)
                    .orElse(-1);
        } catch (java.io.UncheckedIOException e) {
            return -1; // the connection closed
        }
    }

    /** A test's steps against a running server with the API and a configuration database. */
    interface Scenario {
        void run(HttpClient client, String root, RadiusServer radius, ConfigDatabase db) throws Exception;
    }

    private void run(Scenario scenario) throws Exception {
        run(Map.of(), scenario);
    }

    private void run(Map<String, String> more, Scenario scenario) throws Exception {
        Path users = Files.writeString(dir.resolve("users"), "nemo    Cleartext-Password := \"arctangent\"\n");
        Path key = Files.writeString(
                dir.resolve("key"), java.util.Base64.getEncoder().encodeToString(new byte[32]));
        Map<String, String> settings = new HashMap<>(Map.ofEntries(
                Map.entry("server.id", "1"),
                Map.entry("server.listen.host", "127.0.0.1"),
                Map.entry("server.listen.port", "0"),
                Map.entry("server.aeron.dir", dir.resolve("aeron").toString()),
                Map.entry("cluster.members", "localhost"),
                Map.entry("cluster.base.port", Integer.toString(io.radiusward.testing.Ports.freePortBase(1))),
                Map.entry("server.auth.enabled", "true"),
                Map.entry("server.auth.port", "0"),
                Map.entry("auth.stores", "local"),
                Map.entry("auth.store.local.type", "file"),
                Map.entry("auth.store.local.path", users.toString()),
                Map.entry("auth.plugins.dir", dir.resolve("no-plugins").toString()),
                Map.entry("auth.reject.delay", "0s"),
                Map.entry("nas.local.address", "10.9.9.9"),
                Map.entry("nas.local.secret", "local-secret"),
                Map.entry("virtual-server.marina.accounting.port", "0"),
                Map.entry("virtual-server.marina.auth.port", "0"),
                Map.entry("virtual-server.marina.api.token", MARINA_TOKEN),
                Map.entry("config.sql.url", postgres.url()),
                Map.entry("config.sql.user", postgres.user()),
                Map.entry("config.sql.password", postgres.password()),
                Map.entry("config.sql.poll", "200ms"),
                Map.entry("config.secrets.key-file", key.toString())));
        settings.putAll(more);
        Config file = Config.of(settings);
        try (ConfigDatabase db = ConfigDatabase.from(file)) {
            Config start = db.atStart(file, Duration.ofSeconds(10), ServerMain::check);
            try (RadiusServer radius = RadiusServer.fromConfig(start, NasRegistry.from(start), AuthPlugins.NONE)) {
                radius.configDatabase(db);
                db.reloadCheck(radius::checkReload);
                db.activity(
                        radius.virtualServerStats().nas(),
                        i -> radius.virtualServers().byIndex(i) == null
                                ? null
                                : radius.virtualServers().byIndex(i).name(),
                        Duration.ofMillis(200));
                db.start(radius::reload, 1, radius::portRows);
                ApiTokens tokens = ApiTokens.of("config.api.token", TOKEN, radius.virtualServers());
                com.sun.net.httpserver.HttpServer http =
                        com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
                http.createContext("/virtual-servers", new VirtualServersApi(tokens, radius));
                http.createContext("/nas-clients", new NasClientsApi(tokens, radius));
                http.start();
                try (HttpClient client = HttpClient.newHttpClient()) {
                    scenario.run(client, "http://127.0.0.1:" + http.getAddress().getPort(), radius, db);
                } finally {
                    http.stop(0);
                }
            }
        }
    }

    /** The code of the answer to a PAP login from the AP with {@code called}; -1 when none comes. */
    private static int login(int port, String secret, String called, String password) {
        try (RadiusClient client = RadiusClient.udp("127.0.0.1", port, secret)
                .timeout(Duration.ofMillis(1_500))
                .retries(0)) {
            return client.send(client.accessRequest()
                            .messageAuthenticator()
                            .attribute(1, "nemo")
                            .password(password)
                            .attribute(30, called))
                    .map(io.radiusward.client.Response::code)
                    .orElse(-1);
        }
    }

    private static HttpResponse<String> get(HttpClient client, String token, String url) throws Exception {
        return send(client, token, "GET", url, null);
    }

    private static HttpResponse<String> send(HttpClient client, String token, String method, String url, String body)
            throws Exception {
        return send(client, token, method, url, body, null);
    }

    private static HttpResponse<String> send(
            HttpClient client, String token, String method, String url, String body, String ifMatch) throws Exception {
        java.net.http.HttpRequest.Builder b = java.net.http.HttpRequest.newBuilder(java.net.URI.create(url));
        if (ifMatch != null) {
            b.header("If-Match", ifMatch);
        }
        b.header("Authorization", "Bearer " + token)
                .header("Content-Type", "application/json")
                .method(
                        method,
                        body == null
                                ? java.net.http.HttpRequest.BodyPublishers.noBody()
                                : java.net.http.HttpRequest.BodyPublishers.ofString(body));
        return client.send(b.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    private static String field(String json, String name) {
        java.util.regex.Matcher m =
                java.util.regex.Pattern.compile("\"" + name + "\":\"([^\"]*)\"").matcher(json);
        assertThat(m.find()).as(name + " in " + json).isTrue();
        return m.group(1);
    }
}

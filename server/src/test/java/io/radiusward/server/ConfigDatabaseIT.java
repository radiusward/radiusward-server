/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.Await;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * ADR 0074, V6a against a real PostgreSQL: a virtual server defined in the configuration database starts with the
 * RADIUS server, answers the file's NAS entry that names it, moves its port when its row changes, keeps its last good
 * version when a row does not validate, and goes when its row is deleted. Skipped where Docker is missing, a failure
 * where it is required.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
class ConfigDatabaseIT {

    private static final byte[] HOTEL = "hotel-secret".getBytes(StandardCharsets.US_ASCII);

    @TempDir
    Path dir;

    private PostgreSQLContainer postgres;

    @AfterEach
    void stop() {
        if (postgres != null) {
            postgres.stop();
        }
    }

    private Connection connect() throws Exception {
        return DriverManager.getConnection(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());
    }

    /** Inserts or replaces row {@code name} with {@code settings} (a JSON object), with a new version. */
    private void put(String name, String settings) throws Exception {
        try (Connection c = connect();
                PreparedStatement st = c.prepareStatement("INSERT INTO radiusward_config.virtual_server (name,"
                        + " settings, changed_by) VALUES (?, ?::jsonb, 'test') ON CONFLICT (name) DO UPDATE SET"
                        + " settings = EXCLUDED.settings, version = nextval('radiusward_config.virtual_server_version'),"
                        + " changed_at = now()")) {
            st.setString(1, name);
            st.setString(2, settings);
            st.executeUpdate();
        }
    }

    private void delete(String name) throws Exception {
        try (Connection c = connect();
                PreparedStatement st =
                        c.prepareStatement("DELETE FROM radiusward_config.virtual_server WHERE name = ?")) {
            st.setString(1, name);
            st.executeUpdate();
        }
    }

    @Test
    void aVirtualServerFromTheDatabaseStartsMovesStaysWhenBrokenAndGoes() throws Exception {
        DockerRequirement.check(
                DockerClientFactory.instance().isDockerAvailable(), Boolean.getBoolean("radiusward.require.docker"));
        postgres = new PostgreSQLContainer("postgres:17-alpine");
        postgres.start();
        Await.database(postgres.getJdbcUrl(), postgres.getUsername(), postgres.getPassword());

        Path users = Files.writeString(dir.resolve("users"), "nemo    Cleartext-Password := \"arctangent\"\n");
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
                Map.entry("nas.local.address", "127.0.0.1"),
                Map.entry("nas.local.secret", new String(AuthAgentTest.SECRET, StandardCharsets.US_ASCII)),
                Map.entry("nas.hotel.address", "127.0.0.1"),
                Map.entry("nas.hotel.secret", "hotel-secret"),
                Map.entry("nas.hotel.virtual-server", "harbour"), // defined in the database
                Map.entry("config.sql.url", postgres.getJdbcUrl()),
                Map.entry("config.sql.user", postgres.getUsername()),
                Map.entry("config.sql.password", postgres.getPassword()),
                Map.entry("config.sql.poll", "200ms")));
        Config file = Config.of(settings);

        // the schema and its table are created on the first read; harbour's row before the start
        try (ConfigDatabase.Source first = jdbc(file)) {
            assertThat(first.read()).isEmpty();
        }
        put("harbour", "{\"accounting.port\": 0, \"auth.port\": 0}");

        try (ConfigDatabase db = ConfigDatabase.from(file)) {
            Config start = db.atStart(file, Duration.ofSeconds(10), ServerMain::check);
            try (RadiusServer radius = RadiusServer.fromConfig(start, NasRegistry.from(start), AuthPlugins.NONE)) {
                radius.configDatabase(db);
                db.start(radius::reload);

                int harbour = radius.authPort("harbour");
                assertThat(harbour).isPositive().isNotEqualTo(radius.authPort());
                assertThat(decide(harbour, HOTEL))
                        .as("the file's hotel entry, on harbour's port")
                        .isEqualTo(RadiusCode.ACCESS_ACCEPT);
                assertThat(radius.stateJson())
                        .contains("\"harbour\":{\"source\":\"database\"")
                        .contains("\"configDatabase\":{\"rows\":1,\"applied\":1");

                // 1. its row moves its port: the new one answers (the old one drains, V5a)
                int moved = io.radiusward.testing.Ports.freePort();
                put("harbour", "{\"accounting.port\": 0, \"auth.port\": " + moved + "}");
                Await.until(
                        Duration.ofSeconds(10), "harbour on its new port", () -> radius.authPort("harbour") == moved);
                assertThat(decide(moved, HOTEL)).isEqualTo(RadiusCode.ACCESS_ACCEPT);

                // 2. a row that does not validate: refused, harbour stays as it was
                put("harbour", "{\"accounting.port\": \"not-a-port\", \"auth.port\": 0}");
                Await.until(
                        Duration.ofSeconds(10),
                        "the bad row refused",
                        () -> radius.stateJson()
                                .contains("\"refused\":{\"harbour\":\"virtual-server.harbour.accounting.port"));
                assertThat(radius.authPort("harbour")).isEqualTo(moved);
                assertThat(decide(moved, HOTEL)).isEqualTo(RadiusCode.ACCESS_ACCEPT);

                // 3. a second virtual server appears; a nested value is refused
                put("lounge", "{\"accounting.port\": 0, \"auth.port\": 0}");
                put("pier", "{\"accounting.port\": {\"port\": 1}}");
                Await.until(
                        Duration.ofSeconds(10),
                        "lounge listening",
                        () -> radius.virtualServers().named("lounge") != null);
                assertThat(radius.authPort("lounge")).isPositive();
                Await.until(
                        Duration.ofSeconds(10),
                        "pier refused",
                        () -> radius.stateJson()
                                .contains(
                                        "\"pier\":\"virtual-server.pier.accounting.port: a string, number or boolean"));

                // 4. its row deleted: lounge goes
                int lounge = radius.authPort("lounge");
                delete("lounge");
                Await.until(
                        Duration.ofSeconds(10),
                        "lounge gone",
                        () -> radius.virtualServers().named("lounge") == null);
                Await.until(
                        Duration.ofSeconds(5),
                        "lounge's port closed",
                        () -> radius.ports("auth").stream().noneMatch(p -> p.port() == lounge));
            }
        }
    }

    private static ConfigDatabase.Source jdbc(Config file) {
        return new ConfigDatabase.Jdbc(
                file.string("config.sql.url"),
                file.string("config.sql.user"),
                file.string("config.sql.password"),
                io.radiusward.export.SqlMigrations.Manage.AUTO);
    }

    /** The code of the answer to one Access-Request for nemo signed with {@code secret}; -1 for none. */
    private static int decide(int port, byte[] secret) throws Exception {
        byte[] request = AuthAgentTest.accessRequest(1, "nemo", "arctangent", secret);
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(3_000);
            socket.send(new DatagramPacket(request, request.length, InetAddress.getLoopbackAddress(), port));
            byte[] answer = new byte[4096];
            DatagramPacket p = new DatagramPacket(answer, answer.length);
            try {
                socket.receive(p);
            } catch (SocketTimeoutException e) {
                return -1;
            }
            return answer[0] & 0xFF;
        }
    }
}

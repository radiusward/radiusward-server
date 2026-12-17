/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.e2e;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.client.PacketBuilder;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.testing.Await;
import io.radiusward.testing.Ports;
import io.radiusward.testing.Reports;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import org.junit.jupiter.api.Test;

/**
 * Virtual servers (ADR 0074) on separate processes with a real cluster: harbour has ports, a NAS entry and users of its
 * own; its logins are decided by its own users, its accounting is committed like default's. Marina, added by SIGHUP,
 * answers once its file names it; a NAS on a virtual server's port that is not one of its entries gets no answer. Both
 * come back from the file after the RADIUS server restarts.
 */
@Epic("RADIUS server")
@Feature("Virtual servers")
@Link(
        name = "ADR 0074",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0074-virtual-servers.md")
class VirtualServersIT extends E2eTestBase {

    private int authPort;
    private int harbourAccounting;
    private int harbourAuth;
    private int marinaAccounting;
    private int marinaAuth;
    private Path staff;
    private Path guests;
    private int identifier;

    @Override
    void configure(ProcessCluster cluster) throws Exception {
        authPort = Ports.freePort();
        harbourAccounting = Ports.freePort();
        harbourAuth = Ports.freePort();
        marinaAccounting = Ports.freePort();
        marinaAuth = Ports.freePort();
        staff = Files.writeString(dir.resolve("staff"), "alice Cleartext-Password := \"alice-pw\"\n");
        guests = Files.writeString(dir.resolve("guests"), "guest Cleartext-Password := \"guest-pw\"\n");
        cluster.serverConfig("server-a", serverA(false));
    }

    /** server-a's settings: default's users, harbour with its own; with marina once a reload adds it. */
    private String serverA(boolean marina) {
        String settings = """
                server.auth.enabled=true
                server.auth.port=%d
                auth.stores=staff
                auth.store.staff.type=file
                auth.store.staff.path=%s
                auth.reject.delay=0s
                virtual-server.harbour.accounting.port=%d
                virtual-server.harbour.auth.port=%d
                virtual-server.harbour.auth.stores=guests
                virtual-server.harbour.auth.store.guests.type=file
                virtual-server.harbour.auth.store.guests.path=%s
                nas.hotel.address=127.0.0.1
                nas.hotel.secret=%s
                nas.hotel.virtual-server=harbour
                """.formatted(authPort, staff, harbourAccounting, harbourAuth, guests, ProcessCluster.SECRET);
        if (marina) {
            settings += """
                    virtual-server.marina.accounting.port=%d
                    virtual-server.marina.auth.port=%d
                    nas.dock.address=127.0.0.1
                    nas.dock.secret=%s
                    nas.dock.virtual-server=marina
                    """.formatted(marinaAccounting, marinaAuth, ProcessCluster.SECRET);
        }
        return settings;
    }

    @Test
    void eachVirtualServerDecidesItsOwnLoginsAndCommitsItsAccountingThroughTheCluster() throws Exception {
        Reports.step("logins: each virtual server's own users on its own port", () -> {
            assertThat(code(authPort, "alice", "alice-pw")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(code(authPort, "guest", "guest-pw"))
                    .as("harbour's user is not default's")
                    .isEqualTo(RadiusCode.ACCESS_REJECT);
            assertThat(code(harbourAuth, "guest", "guest-pw")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
            assertThat(code(harbourAuth, "alice", "alice-pw"))
                    .as("default's user is not harbour's")
                    .isEqualTo(RadiusCode.ACCESS_REJECT);
        });
        Reports.step("accounting on harbour's port is committed by the cluster", () -> {
            nas.ack(harbourAccounting, Nas.request(1, 1, "harbour-1", 0));
            nas.ack(cluster.radiusPort("server-a"), Nas.request(2, 1, "default-1", 0));
            Await.until(
                    Duration.ofSeconds(10),
                    "harbour's requests counted",
                    () -> cluster.state("server-a")
                            .matches("(?s).*\"harbour\":\\{[^}]*\"accounting\":\\{[^}]*\"requests\":[1-9].*"));
        });
        Reports.step(
                "marina's port does not exist before the reload",
                () -> assertThat(nas.exchange(
                                marinaAccounting, Nas.request(3, 1, "marina-1", 0), 2, Duration.ofMillis(500)))
                        .isNull());

        cluster.serverConfig("server-a", serverA(true));
        cluster.hangUp("server-a");
        Reports.step("SIGHUP adds marina: its own ports, its NAS entry", () -> {
            Await.until(
                    Duration.ofSeconds(10),
                    "marina in server-a's state",
                    () -> cluster.state("server-a").contains("\"marina\":{"));
            nas.ack(marinaAccounting, Nas.request(4, 1, "marina-1", 0));
            assertThat(code(marinaAuth, "alice", "alice-pw"))
                    .as("marina decides with default's users")
                    .isEqualTo(RadiusCode.ACCESS_ACCEPT);
        });

        cluster.stop("server-a");
        cluster.start("server-a");
        cluster.awaitReady("server-a");
        Reports.step("after a restart, both come back from the file", () -> {
            nas.ack(harbourAccounting, Nas.request(5, 3, "harbour-1", 60));
            nas.ack(marinaAccounting, Nas.request(6, 3, "marina-1", 60));
            assertThat(code(harbourAuth, "guest", "guest-pw")).isEqualTo(RadiusCode.ACCESS_ACCEPT);
        });
        assertThat(cluster.running("server-b"))
                .as("server-b, without virtual servers, untouched")
                .isTrue();
    }

    @Test
    void aNasThatIsNotAnEntryOfTheVirtualServerItReachesGetsNoAnswer() throws Exception {
        cluster.serverConfig(
                "server-a", serverA(false).replace("nas.hotel.address=127.0.0.1", "nas.hotel.address=192.0.2.7"));
        cluster.stop("server-a");
        cluster.start("server-a");
        cluster.awaitReady("server-a");
        assertThat(nas.exchange(harbourAccounting, Nas.request(1, 1, "stranger-1", 0), 2, Duration.ofMillis(500)))
                .as("127.0.0.1 is default's entry only: not on harbour's port")
                .isNull();
        nas.ack(cluster.radiusPort("server-a"), Nas.request(2, 1, "stranger-1", 0));
        Await.until(
                Duration.ofSeconds(10),
                "counted as unknown on harbour",
                () -> cluster.state("server-a").matches("(?s).*\"harbour\":\\{.*\"unknownNas\":[1-9].*"));
    }

    /** The code of the answer to a PAP Access-Request from 127.0.0.1 on {@code port}. */
    private int code(int port, String user, String password) {
        byte[] request = PacketBuilder.accessRequest(++identifier)
                .messageAuthenticator()
                .attribute(1, user)
                .password(password)
                .secret(Nas.SECRET)
                .build();
        byte[] reply = nas.answer(port, request, 3, Duration.ofSeconds(3));
        assertThat(reply).as(user + " on port " + port + " answered").isNotNull();
        return reply[0] & 0xFF;
    }
}

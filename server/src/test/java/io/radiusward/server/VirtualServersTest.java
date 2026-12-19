/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import java.net.InetAddress;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class VirtualServersTest {

    private static Config config(String... kv) {
        Map<String, String> m = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put(kv[i], kv[i + 1]);
        }
        return Config.of(m);
    }

    private static void refused(Config config, int authPort, String says) {
        assertThatThrownBy(() -> VirtualServers.from(config, "0.0.0.0", 1813, authPort))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining(says);
    }

    @Test
    void theTransportsAVirtualServersPortsMayUseAreTheServersOwn() {
        assertThat(VirtualServers.from(config(), "0.0.0.0", 1813, -1).transports())
                .isEqualTo(new VirtualServers.Transports(false, false, false, false, false));
        assertThat(VirtualServers.from(
                                config(
                                        "radsec.enabled", "true",
                                        "radsec.dtls.enabled", "true",
                                        "radius.tcp.enabled", "true",
                                        "tacacs.enabled", "true"),
                                "0.0.0.0",
                                1813,
                                1812)
                        .transports())
                .isEqualTo(new VirtualServers.Transports(true, true, true, true, true));
    }

    @Test
    void aVirtualServerMayGoWithoutUdpWhenItHasAnotherTransport() {
        VirtualServers v = VirtualServers.from(
                config(
                        "radsec.enabled", "true",
                        "virtual-server.lab.radsec.port", "22084",
                        "virtual-server.lab.tacacs.plain.port", "22049",
                        "tacacs.enabled", "true"),
                "0.0.0.0",
                1813,
                1812);
        VirtualServers.VirtualServer lab = v.named("lab");
        assertThat(lab.accountingPort()).as("no UDP").isEqualTo(-1);
        assertThat(lab.authPort()).as("no UDP, though authentication is on").isEqualTo(-1);
        assertThat(lab.radsecPort()).isEqualTo(22084);
    }

    @Test
    void defaultFirstThenTheOthersInNameOrderOnTheirOwnPorts() {
        VirtualServers v = VirtualServers.from(
                config(
                        "virtual-server.marina.accounting.port", "21823",
                        "virtual-server.marina.auth.port", "21822",
                        "virtual-server.harbour-guests.accounting.port", "21813",
                        "virtual-server.harbour-guests.auth.port", "21812",
                        "virtual-server.harbour-guests.listen.host", "10.8.0.10"),
                "0.0.0.0",
                1813,
                1812);
        assertThat(v.all())
                .containsExactly(
                        new VirtualServers.VirtualServer("default", 0, "0.0.0.0", 1813, 1812),
                        new VirtualServers.VirtualServer("harbour-guests", 1, "10.8.0.10", 21813, 21812),
                        new VirtualServers.VirtualServer("marina", 2, "0.0.0.0", 21823, 21822));
        assertThat(v.any()).isTrue();
        assertThat(v.named("marina").index()).isEqualTo(2);
        assertThat(v.named("nope")).isNull();
        assertThat(VirtualServers.from(config(), "0.0.0.0", 1813, -1).all())
                .as("without virtual-server.*: default only, as before")
                .containsExactly(new VirtualServers.VirtualServer("default", 0, "0.0.0.0", 1813, -1));
    }

    @Test
    void namesPortsAndAuthenticationAreChecked() {
        refused(config("virtual-server.default.accounting.port", "21813"), -1, "default is configured by");
        refused(config("virtual-server.Harbour.accounting.port", "21813"), -1, "lower-case letters");
        refused(config("virtual-server.a-name-that-is-far-too-long-for-it.accounting.port", "1"), -1, "31 characters");
        refused(
                config("virtual-server.h.auth.port", "21812"),
                1812,
                "auth.port: needs virtual-server.h.accounting.port");
        refused(
                config("virtual-server.h.listen.host", "10.0.0.1"),
                1812,
                "accounting.port: required, a UDP port of its own, unless it has another transport");
        refused(config("virtual-server.h.accounting.port", "21813"), 1812, "auth.port: required while");
        refused(
                config("virtual-server.h.accounting.port", "21813", "virtual-server.h.auth.port", "21812"),
                -1,
                "auth.port: needs server.auth.enabled");
        refused(
                config("virtual-server.h.accounting.port", "1813"),
                -1,
                "UDP port 1813 is already taken by" + " server.listen.port");
        refused(
                config(
                        "virtual-server.a.accounting.port",
                        "21813",
                        "virtual-server.b.accounting.port",
                        "21813",
                        "virtual-server.b.listen.host",
                        "10.0.0.1"),
                -1,
                "already taken by virtual-server.a.accounting.port");
        refused(
                config("radsec.dtls.enabled", "true", "virtual-server.h.accounting.port", "2083"),
                -1,
                "already taken by radsec.dtls.port");
        assertThat(VirtualServers.from(
                                config(
                                        "virtual-server.a.accounting.port", "21813",
                                        "virtual-server.a.listen.host", "10.0.0.1",
                                        "virtual-server.b.accounting.port", "21813",
                                        "virtual-server.b.listen.host", "10.0.0.2"),
                                "127.0.0.1",
                                1813,
                                -1)
                        .size())
                .as("the same port on two addresses")
                .isEqualTo(3);
    }

    @Test
    void nasEntriesAreLookedUpWithinTheirVirtualServer() throws Exception {
        Config c = config(
                "virtual-server.harbour.accounting.port", "21813",
                "nas.core.address", "10.0.0.1",
                "nas.core.secret", "s",
                "nas.hotel.address", "10.0.0.1",
                "nas.hotel.secret", "t",
                "nas.hotel.virtual-server", "harbour",
                "nas.aps.address", "81.2.69.160/29",
                "nas.aps.secret", "u",
                "nas.aps.virtual-server", "harbour");
        NasRegistry registry = NasRegistry.configured(c);
        InetAddress core = InetAddress.getByName("10.0.0.1");
        InetAddress ap = InetAddress.getByName("81.2.69.161");
        assertThat(registry.lookup(core).name()).isEqualTo("core");
        assertThat(registry.lookup(0, core).name()).isEqualTo("core");
        assertThat(registry.lookup(1, core).name())
                .as("the same address, another entry")
                .isEqualTo("hotel");
        assertThat(registry.lookup(1, ap).name()).isEqualTo("aps");
        assertThat(registry.lookup(ap))
                .as("other transports see default's entries only")
                .isNull();
        assertThat(registry.clients()).extracting(NasClient::name).containsExactlyInAnyOrder("core", "hotel", "aps");
        assertThat(registry.virtualServerOf(registry.lookup(1, ap))).isEqualTo(1);
        assertThat(registry.virtualServers()).isEqualTo(2);

        assertThatThrownBy(() -> registry.replace(
                        NasRegistry.configured(config("nas.core.address", "10.0.0.1", "nas.core.secret", "s"))))
                .as("a reload never gives a virtual server's index back (V5a): the registry never shrinks")
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("never given back");
    }

    @Test
    void anEntryOfAnotherVirtualServerNamesAKnownOneAndUsesItsTransports() {
        List<String> v = List.of("virtual-server.h.accounting.port", "21813");
        assertThatThrownBy(() -> NasRegistry.configured(
                        config("nas.x.address", "10.0.0.1", "nas.x.secret", "s", "nas.x.virtual-server", "nope")))
                .hasMessageContaining("nas.x.virtual-server: no virtual server nope; known: default");
        assertThatThrownBy(() -> NasRegistry.configured(config(
                        v.get(0),
                        v.get(1),
                        "nas.x.address",
                        "10.0.0.1",
                        "nas.x.secret",
                        "s",
                        "nas.x.virtual-server",
                        "h",
                        "nas.x.radsec",
                        "true")))
                .hasMessageContaining("nas.x.radsec: h has no RadSec port");
        assertThatThrownBy(() -> NasRegistry.configured(config(
                        v.get(0),
                        v.get(1),
                        "nas.x.address",
                        "10.0.0.1",
                        "nas.x.secret",
                        "s",
                        "nas.x.virtual-server",
                        "h",
                        "nas.x.tcp",
                        "true")))
                .hasMessageContaining("nas.x.tcp: h has no TCP ports");
        assertThatThrownBy(() -> NasRegistry.configured(config(
                        v.get(0),
                        v.get(1),
                        "nas.x.address",
                        "10.0.0.1",
                        "nas.x.secret",
                        "s",
                        "nas.x.virtual-server",
                        "h",
                        "nas.x.dtls",
                        "true")))
                .hasMessageContaining("nas.x.dtls: h has no DTLS port");
        assertThatThrownBy(() -> NasRegistry.configured(config(
                        v.get(0),
                        v.get(1),
                        "nas.x.address",
                        "10.0.0.1",
                        "nas.x.secret",
                        "s",
                        "nas.x.virtual-server",
                        "h",
                        "nas.x.tacacs",
                        "true")))
                .hasMessageContaining("nas.x.tacacs: h has no TACACS+ TLS port");
        assertThatThrownBy(() -> NasRegistry.configured(config(
                        v.get(0),
                        v.get(1),
                        "nas.x.address",
                        "10.0.0.1",
                        "nas.x.secret",
                        "s",
                        "nas.x.virtual-server",
                        "h",
                        "nas.x.tacacs.key",
                        "k")))
                .hasMessageContaining("nas.x.tacacs.key: h has no plain TACACS+ port");
        assertThat(NasRegistry.configured(config(
                                v.get(0),
                                v.get(1),
                                "virtual-server.h.radsec.port",
                                "22083",
                                "nas.x.radsec",
                                "true",
                                "nas.x.radsec.identity",
                                "ap.example",
                                "nas.x.virtual-server",
                                "h"))
                        .clients())
                .as("by its certificate alone on h's RadSec listener")
                .hasSize(1);
        assertThatThrownBy(() -> NasRegistry.configured(config(
                        v.get(0),
                        v.get(1),
                        "nas.x.radsec",
                        "true",
                        "nas.x.radsec.identity",
                        "ap.example",
                        "nas.x.virtual-server",
                        "h")))
                .hasMessageContaining("nas.x.virtual-server: an entry of h needs an address");
    }

    @Test
    void udpRoutesNumberTheSocketAndNeverLookLikeTacacsOrRadsecRoutes() {
        assertThat(RadsecLink.udpRoute(0)).isEqualTo(RadsecLink.UDP);
        for (int socket : new int[] {0, 1, 2, VirtualServers.MAX - 1}) {
            long route = RadsecLink.udpRoute(socket);
            assertThat(RadsecLink.isUdp(route)).isTrue();
            assertThat(RadsecLink.udpSocket(route)).isEqualTo(socket);
            assertThat(TacacsLink.tacacs(route)).isFalse();
        }
        long tacacs = TacacsLink.route(TacacsLink.MAX_CONNECTIONS - 1, 0x7FFF_FFFF, 255, 255);
        assertThat(TacacsLink.tacacs(tacacs)).isTrue();
        assertThat(RadsecLink.isUdp(tacacs)).isFalse();
        assertThat(RadsecLink.isUdp(RadsecLink.route(5, 7))).isFalse();
    }

    @Test
    void aVirtualServerUsesItsOwnAuthSettingsOnlyOrDefaultsNeverAMix() {
        Config c = config(
                "auth.stores", "staff",
                "auth.store.staff.type", "file",
                "auth.log.dir", "/var/log/r",
                "virtual-server.h.accounting.port", "21813",
                "virtual-server.h.auth.stores", "guests",
                "virtual-server.m.accounting.port", "21823",
                "virtual-server.m.auth.port", "21822");
        assertThat(VirtualServerAuth.own(c, "h")).isTrue();
        assertThat(VirtualServerAuth.own(c, "m"))
                .as("auth.port is its port, not a setting")
                .isFalse();
        assertThat(VirtualServerAuth.own(c, "default")).isFalse();
        Config h = VirtualServerAuth.of(c, "h");
        assertThat(h.string("auth.stores")).isEqualTo("guests");
        assertThat(h.has("auth.store.staff.type")).isFalse();
        assertThat(h.string("auth.log.dir")).as("the process's log").isEqualTo("/var/log/r");
        assertThat(VirtualServerAuth.of(c, "m")).isSameAs(c);
    }

    @Test
    void radsecAndTcpPortsOfTheirOwnNeedTheTransportOnAndNeverATakenPort() {
        Config both = config(
                "radsec.enabled", "true",
                "radius.tcp.enabled", "true",
                "virtual-server.h.accounting.port", "21813",
                "virtual-server.h.radsec.port", "22083",
                "virtual-server.h.tcp.auth.port", "22812",
                "virtual-server.h.tcp.accounting.port", "22813");
        VirtualServers.VirtualServer h =
                VirtualServers.from(both, "0.0.0.0", 1813, -1).named("h");
        assertThat(h)
                .isEqualTo(new VirtualServers.VirtualServer(
                        "h",
                        1,
                        "0.0.0.0",
                        Map.of(
                                PortKind.ACCOUNTING, 21813,
                                PortKind.RADSEC, 22083,
                                PortKind.TCP_AUTH, 22812,
                                PortKind.TCP_ACCOUNTING, 22813)));
        assertThat(h.port(PortKind.AUTH)).as("authentication off: none").isEqualTo(-1);
        assertThat(h.peerPorts())
                .as("the restart-only ones, in kind order")
                .containsExactly(
                        Map.entry(PortKind.RADSEC, 22083),
                        Map.entry(PortKind.TCP_AUTH, 22812),
                        Map.entry(PortKind.TCP_ACCOUNTING, 22813));
        assertThat(h.streams()).isTrue();
        assertThat(VirtualServers.from(both, "0.0.0.0", 1813, -1).get(0).streams())
                .as("default's are radsec.* and radius.tcp.*")
                .isFalse();
        refused(
                config("virtual-server.h.accounting.port", "21813", "virtual-server.h.radsec.port", "22083"),
                -1,
                "virtual-server.h.radsec.port: needs radsec.enabled");
        refused(
                config("virtual-server.h.accounting.port", "21813", "virtual-server.h.tcp.auth.port", "22812"),
                -1,
                "virtual-server.h.tcp.auth.port: needs radius.tcp.enabled");
        refused(
                config(
                        "radius.tcp.enabled",
                        "true",
                        "virtual-server.h.accounting.port",
                        "21813",
                        "virtual-server.h.tcp.accounting.port",
                        "22813"),
                -1,
                "virtual-server.h.tcp.auth.port: required with virtual-server.h.tcp.accounting.port");
        refused(
                config(
                        "radsec.enabled",
                        "true",
                        "virtual-server.h.accounting.port",
                        "21813",
                        "virtual-server.h.radsec.port",
                        "2083"),
                -1,
                "virtual-server.h.radsec.port: TCP port 2083 is already taken by radsec.port");
        refused(
                config(
                        "radsec.enabled",
                        "true",
                        "radius.tcp.enabled",
                        "true",
                        "virtual-server.h.accounting.port",
                        "21813",
                        "virtual-server.h.radsec.port",
                        "22083",
                        "virtual-server.h.tcp.auth.port",
                        "22083",
                        "virtual-server.h.tcp.accounting.port",
                        "22813"),
                -1,
                "virtual-server.h.tcp.auth.port: TCP port 22083 is already taken by virtual-server.h.radsec.port");
        assertThat(VirtualServers.from(
                                config("radsec.enabled", "true", "virtual-server.h.accounting.port", "2083"),
                                "0.0.0.0",
                                1813,
                                -1)
                        .named("h")
                        .accountingPort())
                .as("UDP and TCP are apart: 2083/udp is free while RadSec has 2083/tcp")
                .isEqualTo(2083);
        refused(
                config("virtual-server.h.accounting.port", "21813", "virtual-server.h.dtls.port", "22084"),
                -1,
                "virtual-server.h.dtls.port: needs radsec.dtls.enabled");
        refused(
                config(
                        "radsec.dtls.enabled",
                        "true",
                        "virtual-server.h.accounting.port",
                        "21813",
                        "virtual-server.h.dtls.port",
                        "21813"),
                -1,
                "virtual-server.h.dtls.port: UDP port 21813 is already taken by virtual-server.h.accounting.port");
        assertThat(VirtualServers.from(
                                config(
                                        "radsec.dtls.enabled",
                                        "true",
                                        "virtual-server.h.accounting.port",
                                        "21813",
                                        "virtual-server.h.dtls.port",
                                        "22084"),
                                "0.0.0.0",
                                1813,
                                -1)
                        .named("h")
                        .dtlsPort())
                .isEqualTo(22084);
        refused(
                config("virtual-server.h.accounting.port", "21813", "virtual-server.h.tacacs.plain.port", "2049"),
                -1,
                "virtual-server.h.tacacs.plain.port: needs tacacs.enabled");
        refused(
                config(
                        "tacacs.enabled",
                        "true",
                        "virtual-server.h.accounting.port",
                        "21813",
                        "virtual-server.h.tacacs.tls.port",
                        "2300"),
                -1,
                "virtual-server.h.tacacs.tls.port: needs a certificate, its own");
        refused(
                config(
                        "tacacs.enabled",
                        "true",
                        "nas.r.tacacs.key",
                        "k",
                        "virtual-server.h.accounting.port",
                        "21813",
                        "virtual-server.h.tacacs.plain.port",
                        "49"),
                -1,
                "virtual-server.h.tacacs.plain.port: TCP port 49 is already taken by tacacs.plain.port");
        assertThat(VirtualServers.from(
                                config(
                                        "tacacs.enabled",
                                        "true",
                                        "virtual-server.h.accounting.port",
                                        "21813",
                                        "virtual-server.h.tacacs.plain.port",
                                        "49"),
                                "0.0.0.0",
                                1813,
                                -1)
                        .named("h")
                        .tacacsPlainPort())
                .as("default's plain port is open only when a device has a key")
                .isEqualTo(49);
    }

    @Test
    void exposedPortsAreUdpOrTcpPortsAndSayNothingWhenUnset() {
        VirtualServers none = VirtualServers.from(config(), "0.0.0.0", 1813, -1);
        assertThat(none.exposed(1813, false)).as("not set: nothing said").isNull();
        VirtualServers some =
                VirtualServers.from(config("server.exposed.ports", "1813/udp, 2083/TCP"), "0.0.0.0", 1813, -1);
        assertThat(some.exposed(1813, false)).isTrue();
        assertThat(some.exposed(1813, true)).as("TCP is another port").isFalse();
        assertThat(some.exposed(2083, true)).isTrue();
        assertThat(some.exposed(-1, true)).as("not bound").isNull();
        refused(config("server.exposed.ports", "1813"), -1, "server.exposed.ports: 1813 is not a port/udp or port/tcp");
        refused(config("server.exposed.ports", "70000/udp"), -1, "server.exposed.ports: 70000/udp is not");
    }

    @Test
    void defaultsTacacsListenersAreForItsOwnDevicesAndATlsPortNeedsATlsDevice() {
        Config onlyHarbour = config(
                "tacacs.enabled", "true",
                "virtual-server.h.accounting.port", "21813",
                "virtual-server.h.tacacs.plain.port", "4950",
                "nas.r.address", "10.0.0.1",
                "nas.r.secret", "s",
                "nas.r.tacacs.key", "k",
                "nas.r.virtual-server", "h");
        assertThat(VirtualServers.from(onlyHarbour, "0.0.0.0", 1813, -1)
                        .named("h")
                        .tacacsPlainPort())
                .isEqualTo(4950);
        assertThat(TacacsConfig.from(onlyHarbour, "0.0.0.0").plainPort())
                .as("only h's device has a key: default's port 49 is not opened, nor needed")
                .isEqualTo(-1);
        assertThat(VirtualServers.from(
                                config(
                                        "tacacs.enabled", "true",
                                        "tacacs.tls.ca", "/ca.pem",
                                        "virtual-server.h.accounting.port", "21813",
                                        "virtual-server.h.tacacs.tls.port", "3301",
                                        "nas.r.address", "10.0.0.1",
                                        "nas.r.tacacs.key", "k",
                                        "nas.r.virtual-server", "h"),
                                "0.0.0.0",
                                1813,
                                -1)
                        .named("h")
                        .tacacsTlsPort())
                .as("its TLS port before any of its devices uses TLS: they may come with a reload or the database")
                .isEqualTo(3301);
    }

    @Test
    void everyPortKindHasItsNamesAndOnlyTheUdpOnesMoveWithAReload() {
        for (PortKind kind : PortKind.values()) {
            assertThat(PortKind.of(kind.wireName)).isSameAs(kind);
            assertThat(kind.protocol).isIn("udp", "tcp");
        }
        assertThat(PortKind.DTLS.protocol).isEqualTo("udp");
        assertThat(PortKind.TCP_AUTH.key).isEqualTo("tcp.auth.port");
        assertThat(java.util.Arrays.stream(PortKind.values()).filter(k -> !k.restartOnly()))
                .containsExactly(PortKind.ACCOUNTING, PortKind.AUTH);
        assertThatThrownBy(() -> PortKind.of("ftp")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void aReloadKeepsIndexesAndNeverGivesOneBack() {
        VirtualServers start = VirtualServers.from(
                config(
                        "virtual-server.harbour.accounting.port", "21813",
                        "virtual-server.marina.accounting.port", "21823"),
                "0.0.0.0",
                1813,
                -1);
        assertThat(start.size()).isEqualTo(3);
        VirtualServers next = VirtualServers.from(
                config(
                        "virtual-server.anchor.accounting.port", "21833",
                        "virtual-server.marina.accounting.port", "21824"),
                "0.0.0.0",
                1813,
                -1,
                start);
        assertThat(next.named("marina").index()).as("kept").isEqualTo(2);
        assertThat(next.named("marina").accountingPort()).isEqualTo(21824);
        assertThat(next.named("anchor").index())
                .as("new: the next never given, not harbour's 1")
                .isEqualTo(3);
        assertThat(next.byIndex(1)).as("harbour's index, removed").isNull();
        assertThat(next.size()).isEqualTo(4);
        VirtualServers again = VirtualServers.from(
                config("virtual-server.harbour.accounting.port", "21813"), "0.0.0.0", 1813, -1, next);
        assertThat(again.named("harbour").index())
                .as("back again: a new number")
                .isEqualTo(4);
        assertThat(again.size()).as("never shrinks").isEqualTo(5);
        assertThat(NasRegistry.configured(config("virtual-server.harbour.accounting.port", "21813"), next)
                        .virtualServers())
                .isEqualTo(5);
    }

    @Test
    void aReloadedHandlerTableGrowsAndKeepsEachHandlersStateSlot() {
        java.util.List<Object> seen = new java.util.ArrayList<>();
        AccessHandler staff = context -> {
            seen.add(context.handlerState());
            context.handlerState("staff-state");
            return AccessHandler.ACCEPT;
        };
        AccessHandler guests = context -> {
            seen.add(context.handlerState());
            context.handlerState("guest-state");
            return AccessHandler.REJECT;
        };
        VirtualServerHandlers handlers = new VirtualServerHandlers(new AccessHandler[] {staff, staff});
        assertThat(handlers.any()).isFalse();
        AccessContext context = new AccessContext();
        context.virtualServer(1);
        handlers.handle(context);
        handlers.replace(new AccessHandler[] {staff, null, staff, guests});
        assertThat(handlers.size()).isEqualTo(4);
        assertThat(handlers.any()).isTrue();
        assertThat(handlers.own()).containsExactly(guests);
        assertThat(handlers.forVirtualServer(1))
                .as("a removed index: default's, never used")
                .isSameAs(staff);
        context.virtualServer(3);
        assertThat(handlers.handle(context)).isEqualTo(AccessHandler.REJECT);
        context.virtualServer(2);
        handlers.handle(context);
        assertThat(seen)
                .as("the worker's state for default's handler survived")
                .containsExactly(null, null, "staff-state");
    }

    @Test
    void eachHandlerKeepsItsOwnWorkerStateAndASharedOneIsOneSlot() {
        java.util.List<Object> seen = new java.util.ArrayList<>();
        AccessHandler staff = context -> {
            seen.add(context.handlerState());
            context.handlerState("staff-state");
            return AccessHandler.ACCEPT;
        };
        AccessHandler guests = context -> {
            seen.add(context.handlerState());
            context.handlerState("guest-state");
            return AccessHandler.REJECT;
        };
        VirtualServerHandlers handlers = new VirtualServerHandlers(new AccessHandler[] {staff, guests, staff});
        assertThat(handlers.any()).isTrue();
        assertThat(handlers.own()).containsExactly(guests);
        AccessContext context = new AccessContext();
        context.virtualServer(0);
        assertThat(handlers.handle(context)).isEqualTo(AccessHandler.ACCEPT);
        context.virtualServer(1);
        assertThat(handlers.handle(context)).isEqualTo(AccessHandler.REJECT);
        context.virtualServer(2);
        handlers.handle(context);
        context.virtualServer(1);
        handlers.handle(context);
        assertThat(seen).containsExactly(null, null, "staff-state", "guest-state");
        assertThat(new VirtualServerHandlers(new AccessHandler[] {staff, staff}).any())
                .isFalse();
    }

    @Test
    void aPreviousSecretNeedsItsEndAndIsNotTheCurrentOne() {
        String[] base = {"nas.x.address", "10.0.0.1", "nas.x.secret", "new"};
        java.util.function.Function<String[], Config> with = extra -> {
            String[] all = java.util.Arrays.copyOf(base, base.length + extra.length);
            System.arraycopy(extra, 0, all, base.length, extra.length);
            return config(all);
        };
        assertThatThrownBy(() -> NasRegistry.configured(with.apply(new String[] {"nas.x.secret.previous", "old"})))
                .hasMessageContaining("nas.x.secret.previous.until: required with nas.x.secret.previous");
        assertThatThrownBy(() -> NasRegistry.configured(
                        with.apply(new String[] {"nas.x.secret.previous.until", "2026-12-16T10:40:00Z"})))
                .hasMessageContaining("nas.x.secret.previous: required with");
        assertThatThrownBy(() -> NasRegistry.configured(with.apply(new String[] {
                    "nas.x.secret.previous", "new", "nas.x.secret.previous.until", "2026-12-16T10:40:00Z"
                })))
                .hasMessageContaining("not the current one");
        assertThatThrownBy(() -> NasRegistry.configured(with.apply(
                        new String[] {"nas.x.secret.previous", "old", "nas.x.secret.previous.until", "tomorrow"})))
                .hasMessageContaining("a time such as 2026-12-16T10:40:00Z");
        NasClient x = NasRegistry.configured(with.apply(new String[] {
                    "nas.x.secret.previous", "old", "nas.x.secret.previous.until", "2026-12-16T10:40:00Z"
                }))
                .clients()
                .iterator()
                .next();
        assertThat(x.previous().untilMillis())
                .isEqualTo(java.time.Instant.parse("2026-12-16T10:40:00Z").toEpochMilli());
        assertThat(new String(x.previous().entry().secret(), java.nio.charset.StandardCharsets.UTF_8))
                .isEqualTo("old");
        assertThat(x.previous().entry().previous())
                .as("the old entry has no previous of its own")
                .isNull();
        assertThat(x.previous().entry().id()).isEqualTo(x.id());
    }

    @Test
    void aVirtualServersTokenIsLongAndItsOwn() {
        refused(
                config("virtual-server.h.accounting.port", "21813", "virtual-server.h.api.token", "short"),
                -1,
                "at least 16 characters");
        refused(
                config(
                        "virtual-server.a.accounting.port", "21813",
                        "virtual-server.a.api.token", "a-token-of-16-chars",
                        "virtual-server.b.accounting.port", "21823",
                        "virtual-server.b.api.token", "a-token-of-16-chars"),
                -1,
                "the same as virtual-server.a.api.token");
        VirtualServers v = VirtualServers.from(
                config(
                        "virtual-server.h.accounting.port",
                        "21813",
                        "virtual-server.h.api.token",
                        "a-token-of-16-chars"),
                "0.0.0.0",
                1813,
                -1);
        assertThat(v.apiTokens()).containsEntry("h", "a-token-of-16-chars");
        assertThatThrownBy(() -> ApiTokens.of("coa.api.token", "a-token-of-16-chars", v))
                .hasMessageContaining("the same as coa.api.token");
        assertThat(ApiTokens.of("coa.api.token", "", v).any())
                .as("a virtual server's token alone")
                .isTrue();
        assertThat(ApiTokens.of("coa.api.token", "", VirtualServers.only("0.0.0.0", 1813, -1))
                        .any())
                .isFalse();
    }

    /** ADR 0074: connection pools of its own for each pool its listeners take slots of, 256 when not set. */
    @Test
    void aVirtualServerHasAPoolOfItsOwnForEachKindOfListener() {
        VirtualServers v = VirtualServers.from(
                config(
                        "radsec.enabled", "true",
                        "radsec.dtls.enabled", "true",
                        "virtual-server.harbour.accounting.port", "21813",
                        "virtual-server.harbour.radsec.port", "22083",
                        "virtual-server.harbour.dtls.port", "22084",
                        "virtual-server.harbour.dtls.associations", "16",
                        "virtual-server.marina.accounting.port", "21814"),
                "0.0.0.0",
                1813,
                -1);
        assertThat(v.named("harbour").pools())
                .containsExactly(Map.entry(ConnectionPool.STREAMS, 256), Map.entry(ConnectionPool.DTLS, 16));
        assertThat(v.named("harbour").pool(ConnectionPool.TACACS)).isZero();
        assertThat(v.named("marina").pools()).as("UDP only: no pools").isEmpty();
        assertThat(v.named("default").pools())
                .as("default's are the transports' own keys")
                .isEmpty();
        assertThat(v.named("harbour"))
                .as("compared with its pools: a reload that resizes one is told apart")
                .isNotEqualTo(new VirtualServers.VirtualServer(
                        "harbour", 1, "0.0.0.0", v.named("harbour").ports()));
    }

    @Test
    void poolSizesAreChecked() {
        refused(
                config(
                        "virtual-server.harbour.accounting.port", "21813",
                        "virtual-server.harbour.dtls.associations", "16"),
                -1,
                "virtual-server.harbour.dtls.associations: no listener of its own uses this pool (dtls.port)");
        refused(
                config(
                        "radsec.enabled", "true",
                        "virtual-server.harbour.accounting.port", "21813",
                        "virtual-server.harbour.radsec.port", "22083",
                        "virtual-server.harbour.radsec.connections", "0"),
                -1,
                "virtual-server.harbour.radsec.connections");
        refused(
                config(
                        "tacacs.enabled", "true",
                        "tacacs.connections", "65000",
                        "nas.hotel.address", "127.0.0.1",
                        "nas.hotel.secret", "hotel-secret",
                        "nas.hotel.tacacs.key", "harbour-key",
                        "nas.hotel.virtual-server", "harbour",
                        "virtual-server.harbour.accounting.port", "21813",
                        "virtual-server.harbour.tacacs.plain.port", "2049",
                        "virtual-server.harbour.tacacs.connections", "1000"),
                -1,
                "66000 TACACS+ connections, more than 65535");
        refused(
                config(
                        "radsec.enabled", "true",
                        "radsec.connections", "65000",
                        "virtual-server.harbour.accounting.port", "21813",
                        "virtual-server.harbour.radsec.port", "22083",
                        "virtual-server.harbour.radsec.connections", "1000"),
                -1,
                "radsec.connections: with every virtual-server.<name>.radsec.connections 66000 RadSec and TCP"
                        + " connections, more than 65535 at once");
    }

    /** ADR 0074: a virtual server's own certificate comes with its key and CA, and nothing of default's mixes in. */
    @Test
    void aVirtualServersOwnCertificateNeedsItsKeyAndCaAndAListenerThatUsesIt() {
        String[] radsec = {
            "radsec.enabled", "true",
            "virtual-server.harbour.accounting.port", "21813",
            "virtual-server.harbour.radsec.port", "22083"
        };
        VirtualServers v = VirtualServers.from(
                config(concat(
                        radsec,
                        "virtual-server.harbour.radsec.certificate",
                        "/etc/harbour/server.pem",
                        "virtual-server.harbour.radsec.key",
                        "/etc/harbour/server.key",
                        "virtual-server.harbour.radsec.ca",
                        "/etc/harbour/ca.pem",
                        "virtual-server.harbour.radsec.revocation",
                        "crl")),
                "0.0.0.0",
                1813,
                -1);
        assertThat(v.named("harbour").ownCertificate(VirtualServers.RADSEC_TLS)).isTrue();
        assertThat(v.named("harbour").ownCertificate(VirtualServers.TACACS_TLS)).isFalse();
        assertThat(v.named("harbour").tls())
                .containsEntry("radsec.certificate", "/etc/harbour/server.pem")
                .containsEntry("radsec.revocation", "crl")
                .doesNotContainKey("radsec.port");
        assertThat(VirtualServers.from(config(radsec), "0.0.0.0", 1813, -1)
                        .named("harbour")
                        .tls())
                .as("none of its own: default's certificate")
                .isEmpty();

        refused(
                config(concat(radsec, "virtual-server.harbour.radsec.certificate", "/etc/harbour/server.pem")),
                -1,
                "virtual-server.harbour.radsec.key: required with virtual-server.harbour.radsec.certificate");
        refused(
                config(concat(
                        radsec,
                        "virtual-server.harbour.radsec.certificate",
                        "/etc/harbour/server.pem",
                        "virtual-server.harbour.radsec.key",
                        "/etc/harbour/server.key")),
                -1,
                "virtual-server.harbour.radsec.ca: required");
        refused(
                config(concat(radsec, "virtual-server.harbour.radsec.ca", "/etc/harbour/ca.pem")),
                -1,
                "virtual-server.harbour.radsec.ca: needs virtual-server.harbour.radsec.certificate");
        refused(
                config(
                        "virtual-server.harbour.accounting.port", "21813",
                        "virtual-server.harbour.tacacs.tls.certificate", "/etc/harbour/server.pem",
                        "virtual-server.harbour.tacacs.tls.key", "/etc/harbour/server.key",
                        "virtual-server.harbour.tacacs.tls.ca", "/etc/harbour/ca.pem"),
                -1,
                "virtual-server.harbour.tacacs.tls.certificate: no listener of its own uses it (tacacs.tls.port)");
    }

    private static String[] concat(String[] a, String... b) {
        String[] all = java.util.Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, all, a.length, b.length);
        return all;
    }
}

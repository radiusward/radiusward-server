/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import io.radiusward.client.Credentials;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.dictionary.Dictionary;
import io.radiusward.units.Units;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/** {@code radclient load}: accounting, Access-Requests or EAP logins at a rate, over UDP or long-lived links. */
final class LoadCommand {

    private final PrintStream out;
    private final PrintStream err;

    LoadCommand(PrintStream out, PrintStream err) {
        this.out = out;
        this.err = err;
    }

    int run(Options o) throws IOException {
        Transport transport = transport(o);
        int defaultPort = transport.secure() ? 2083 : 1813;
        List<InetSocketAddress> servers = new ArrayList<>();
        for (String server : Units.list(o.required("server"))) {
            servers.add(Options.address(server, defaultPort));
        }
        EapLoad.Settings eap = eapLoad(o, servers, transport);
        AccessLoad.Settings access = eap == null ? accessLoad(o, servers, transport) : null;
        int sessions = o.integer("sessions", 1000);
        if (eap != null && sessions == 0 && transport.stream()) {
            transport = Transport.UDP; // no accounting to send: no streams for it
        }
        if (access != null && transport.stream()) {
            if (sessions == 0) {
                transport = Transport.UDP; // no accounting to send: the Access-Requests keep every stream
            } else if (access.servers().equals(servers)) {
                // both loads use the same servers: --connections is the total per server, split between them
                int forAccess = Math.max(1, transport.connections() / 2);
                int forAccounting = Math.max(1, transport.connections() - forAccess);
                access = access.withTransport(transport.withConnections(forAccess));
                transport = transport.withConnections(forAccounting);
            }
        }
        AccessLoad.Settings accessSettings = access;
        java.util.concurrent.atomic.AtomicReference<Object> accessOutcome =
                new java.util.concurrent.atomic.AtomicReference<>();
        Thread accessThread = null;
        if (access != null) {
            accessThread = new Thread(
                    () -> {
                        try {
                            accessOutcome.set(new AccessLoad(accessSettings, out).run());
                        } catch (IOException | RuntimeException e) {
                            accessOutcome.set(e);
                        }
                    },
                    "access-load");
            accessThread.start();
        } else if (eap != null) {
            accessThread = new Thread(
                    () -> {
                        try {
                            accessOutcome.set(new EapLoad(eap, out).run());
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            accessOutcome.set(e);
                        } catch (RuntimeException e) {
                            accessOutcome.set(e);
                        }
                    },
                    "eap-load");
            accessThread.start();
        }
        LoadGenerator.Settings settings = LoadGenerator.Settings.builder(servers, o.secret())
                .nas(o.integer("nas", 10))
                .sessions(sessions)
                .rate(o.integer("rate", 1000))
                .duration(o.duration("duration", Duration.ofSeconds(60)))
                .interim(o.duration("interim", Duration.ofSeconds(10)))
                .timeout(o.timeout())
                .retries(o.retries())
                .retryOtherServer(o.flag("retry-other-server"))
                .stopAtEnd(!o.flag("no-stop"))
                .ackLog(o.has("ack-log") ? Path.of(o.value("ack-log")) : null)
                .firstSession(o.integer("first-session", 0))
                .sharedSessionIds(o.flag("shared-session-ids"))
                .transport(transport)
                .reconnectAt(o.has("reconnect-at") ? o.duration("reconnect-at", null) : null)
                .nasAttributes(vendorBlocks(o))
                .build();
        LoadGenerator.Result result = new LoadGenerator(settings, out).run();
        boolean accessOk = true;
        if (accessThread != null) {
            try {
                accessThread.join();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return RadClient.EXIT_TIMEOUT;
            }
            if (accessOutcome.get() instanceof AccessLoad.Result r) {
                accessOk = r.timeouts() == 0 && r.unexpected() == 0;
            } else if (accessOutcome.get() instanceof EapLoad.Result r) {
                accessOk = r.failed() == 0 && r.rejected() == 0;
            } else {
                err.println("radclient: access load failed: " + accessOutcome.get());
                accessOk = false;
            }
        }
        return result.failed() == 0 && accessOk ? RadClient.EXIT_OK : RadClient.EXIT_TIMEOUT;
    }

    /**
     * {@code load --vendor a,b}: each preset's attributes encoded once, for the load generator to add to every request
     * of a NAS (NAS i gets preset i modulo their number); none without {@code --vendor}.
     */
    static List<byte[]> vendorBlocks(Options o) throws IOException {
        if (!o.has("vendor")) {
            return List.of();
        }
        Dictionary dictionary = o.dictionary();
        List<byte[]> blocks = new ArrayList<>();
        for (String name : Units.list(o.value("vendor"))) {
            List<String> preset = RadClient.VENDOR_PRESETS.get(name.toLowerCase(Locale.ROOT));
            if (preset == null) {
                throw new UsageException(
                        "unknown vendor preset " + name + "; known: " + RadClient.VENDOR_PRESETS.keySet());
            }
            PacketBuilder builder = new PacketBuilder(dictionary, 0);
            preset.forEach(builder::add);
            byte[] packet = builder.build(new byte[] {0});
            blocks.add(java.util.Arrays.copyOfRange(packet, RadiusPacket.HEADER_LENGTH, packet.length));
        }
        return blocks;
    }

    /**
     * The EAP logins of {@code load}: {@code --access-rate} logins a second when {@code --auth-methods} names
     * TLS-based EAP methods ({@code eap-tls}, {@code peap}, {@code ttls}, {@code teap}; not mixed with the others), to
     * the servers of the Access-Request mix over UDP; {@code null} otherwise. They trust {@code --tls-ca}; EAP-TLS
     * presents {@code --tls-cert} and {@code --tls-key}.
     */
    static EapLoad.Settings eapLoad(Options o, List<InetSocketAddress> accountingServers, Transport transport) {
        if (!o.has("access-rate")) {
            return null;
        }
        List<String> names = Units.list(o.value("auth-methods", "pap,chap,mschapv2"));
        List<EapLoad.Method> methods = new ArrayList<>();
        for (String n : names) {
            EapLoad.Method m = EapLoad.Method.parse(n);
            if (m != null) {
                methods.add(m);
            }
        }
        if (methods.isEmpty()) {
            return null;
        }
        if (methods.size() != names.size()) {
            throw new UsageException(
                    "--auth-methods: EAP methods (eap-tls, peap, ttls, teap) cannot be mixed with others");
        }
        if (transport.kind() == Transport.Kind.TCP) {
            throw new UsageException("EAP load goes over UDP or alongside RadSec accounting, not TCP");
        }
        if (!o.has("tls-ca")) {
            throw new UsageException("EAP methods need --tls-ca, the CA of the server's certificate");
        }
        if (methods.contains(EapLoad.Method.EAP_TLS) && !(o.has("tls-cert") && o.has("tls-key"))) {
            throw new UsageException("eap-tls needs --tls-cert and --tls-key, the client's certificate and key");
        }
        AccessLoad.Settings plain = accessLoad(o, accountingServers, Transport.UDP, false);
        int threads = o.integer("eap-threads", 32);
        if (threads < 1) {
            throw new UsageException("--eap-threads must be at least 1");
        }
        javax.net.ssl.SSLContext tls;
        try {
            tls = io.radiusward.units.Pem.clientContext(
                    "TLS",
                    o.has("tls-cert") ? Path.of(o.value("tls-cert")) : null,
                    o.has("tls-key") ? Path.of(o.value("tls-key")) : null,
                    Path.of(o.value("tls-ca")));
        } catch (IOException | java.security.GeneralSecurityException e) {
            throw new UsageException("--tls-*: " + e.getMessage());
        }
        return new EapLoad.Settings(
                plain.servers(),
                plain.secret(),
                plain.users(),
                plain.password(),
                List.copyOf(methods),
                plain.rate(),
                plain.duration(),
                plain.timeout(),
                plain.retries(),
                threads,
                o.flag("eap-resume"),
                tls,
                o.value("eap-tls-identity", plain.users().get(0)));
    }

    /**
     * The Access-Request mix of {@code load}, {@code null} without {@code --access-rate}: to {@code --auth-server}, by
     * default the accounting servers' hosts on port 1812.
     */
    static AccessLoad.Settings accessLoad(Options o, List<InetSocketAddress> accountingServers) {
        return accessLoad(o, accountingServers, Transport.UDP);
    }

    /**
     * As above; over RadSec authentication goes to the accounting servers' port (RFC 6614) unless {@code --auth-server}
     * names others. The two loads run on their own threads, each with its own streams; {@code load} splits
     * {@code --connections} between them when they share the servers.
     */
    static AccessLoad.Settings accessLoad(Options o, List<InetSocketAddress> accountingServers, Transport transport) {
        return accessLoad(o, accountingServers, transport, true);
    }

    private static AccessLoad.Settings accessLoad(
            Options o, List<InetSocketAddress> accountingServers, Transport transport, boolean plainMethods) {
        if (!o.has("access-rate")) {
            return null;
        }
        boolean radsec = transport.secure();
        List<InetSocketAddress> servers = new ArrayList<>();
        if (o.has("auth-server")) {
            for (String server : Units.list(o.value("auth-server"))) {
                servers.add(Options.address(server, radsec ? 2083 : 1812));
            }
        } else if (radsec) {
            servers.addAll(accountingServers);
        } else {
            for (InetSocketAddress a : accountingServers) {
                servers.add(new InetSocketAddress(a.getHostString(), 1812));
            }
        }
        List<Credentials.Method> methods = new ArrayList<>();
        if (plainMethods) {
            for (String m : Units.list(o.value("auth-methods", "pap,chap,mschapv2"))) {
                methods.add(RadClient.method(m));
            }
        }
        List<String> users = Units.list(o.value("auth-users", "load"));
        if (users.isEmpty()) {
            throw new UsageException("--auth-users needs at least one user");
        }
        double rejectRatio;
        try {
            rejectRatio = Double.parseDouble(o.value("reject-ratio", "0.05"));
        } catch (NumberFormatException e) {
            throw new UsageException("--reject-ratio must be a number between 0 and 1");
        }
        if (rejectRatio < 0 || rejectRatio > 1) {
            throw new UsageException("--reject-ratio must be a number between 0 and 1");
        }
        int rate = o.integer("access-rate", 0);
        return new AccessLoad.Settings(
                servers,
                o.secret(),
                List.copyOf(users),
                o.value("auth-password", "load"),
                List.copyOf(methods),
                rate,
                rejectRatio,
                o.duration("duration", Duration.ofSeconds(60)),
                o.timeout(),
                o.retries(),
                transport);
    }

    /**
     * {@code --transport udp|tcp|radsec|dtls}: UDP by default; links with {@code --connections} per server (default 2; with
     * an Access-Request mix to the same servers split between accounting and access, at least one each, and all for
     * the Access-Requests with {@code --sessions 0});
     * RadSec and DTLS with the client's certificate and key ({@code --tls-cert}, {@code --tls-key}) and the servers' CA
     * ({@code --tls-ca}), PEM files.
     */
    static Transport transport(Options o) {
        String kind = o.value("transport", "udp");
        int connections = o.integer("connections", 2);
        return switch (kind) {
            case "udp" -> Transport.UDP;
            case "tcp" -> new Transport(Transport.Kind.TCP, connections, null);
            case "radsec", "dtls" -> {
                if (!o.has("tls-ca")) {
                    throw new UsageException("--transport " + kind + " needs --tls-ca (and --tls-cert, --tls-key)");
                }
                boolean dtls = kind.equals("dtls");
                try {
                    yield new Transport(
                            dtls ? Transport.Kind.DTLS : Transport.Kind.RADSEC,
                            connections,
                            io.radiusward.units.Pem.clientContext(
                                    dtls ? "DTLS" : "TLS",
                                    o.has("tls-cert") ? Path.of(o.value("tls-cert")) : null,
                                    o.has("tls-key") ? Path.of(o.value("tls-key")) : null,
                                    Path.of(o.value("tls-ca"))));
                } catch (IOException | java.security.GeneralSecurityException e) {
                    throw new UsageException("--tls-*: " + e.getMessage());
                }
            }
            default -> throw new UsageException("--transport must be udp, tcp, radsec or dtls");
        };
    }
}

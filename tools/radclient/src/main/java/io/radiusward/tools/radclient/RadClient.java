/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import io.radiusward.client.Credentials;
import io.radiusward.client.RecordedPacket;
import io.radiusward.radius.codec.DecodeStatus;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.dictionary.Dictionary;
import io.radiusward.radius.dictionary.DictionaryLoader;
import io.radiusward.radius.dictionary.ParseMode;
import io.radiusward.units.Units;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * Command-line RADIUS client for testing radiusward (and any RADIUS server): accounting and authentication.
 *
 * <pre>
 * radclient acct   --server 127.0.0.1:1813 --secret testing123 --status start --session-id abc123
 *                  [--vendor cisco] [--user alice] [--nas-ip 192.0.2.1] [--attr Name=Value]...
 *                  [--id N] [--retries 3] [--timeout 3s] [--message-authenticator]
 * radclient auth   --server 127.0.0.1:1812 --secret testing123 --user alice --password secret
 *                  [--method pap|chap|mschapv2] [--nas-ip 192.0.2.1] [--calling-station-id id] [--attr Name=Value]...
 * radclient replay &lt;file.fixture|file.hex&gt; --server host:port --secret s [--id N] [--retries N] [--timeout 3s]
 * radclient decode &lt;file.fixture|file.hex|hex&gt;
 * </pre>
 *
 * <p>Exit codes: 0 verified Accounting-Response or Access-Accept, 1 no response, 2 invalid or unauthentic response,
 * 3 Access-Reject or Access-Challenge, 64 usage error.
 */
public final class RadClient {

    private static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

    static final int EXIT_OK = 0;
    static final int EXIT_TIMEOUT = 1;
    static final int EXIT_BAD_RESPONSE = 2;
    static final int EXIT_NOT_ACCEPTED = 3;
    static final int EXIT_USAGE = 64;

    /** Typical attributes per vendor, mirroring the synthetic fixtures in radius-codec. */
    static final Map<String, List<String>> VENDOR_PRESETS = Map.ofEntries(
            Map.entry(
                    "aruba",
                    List.of(
                            "NAS-Port-Type=Wireless-802.11",
                            "NAS-Identifier=iap-lobby",
                            "Called-Station-Id=000B86A1B2C3",
                            "Aruba.Essid-Name=Corp",
                            "Aruba.Location-Id=lobby-ap")),
            Map.entry(
                    "ubiquiti",
                    List.of(
                            "NAS-Port-Type=Wireless-802.11",
                            "NAS-Identifier=F09FC2112233",
                            "Called-Station-Id=F0-9F-C2-11-22-33:Corp")),
            Map.entry(
                    "open-mesh",
                    List.of(
                            "NAS-Port-Type=Wireless-802.11",
                            "NAS-Identifier=0x",
                            "Called-Station-Id=AC-86-74-12-34-56:OpenMesh-Guest")),
            Map.entry(
                    "mikrotik-hotspot",
                    List.of(
                            "NAS-Port-Type=Wireless-802.11",
                            "NAS-Identifier=hotspot-gw",
                            "NAS-Port-Id=bridge-hotspot",
                            "Called-Station-Id=hotspot1",
                            "Mikrotik.Host-IP=10.5.50.2")),
            Map.entry(
                    "cisco",
                    List.of(
                            "NAS-Port-Type=Virtual",
                            "Cisco.AVPair=connect-progress=Call Up",
                            "Cisco.NAS-Port=0/1/0/100")),
            Map.entry("juniper", List.of("Service-Type=Login-User", "Juniper.Local-User-Name=super-user")),
            // synthetic, sized like a broadband gateway's accounting: a dozen Cisco AVPairs (about 450 bytes), the
            // kind of attributes without a column of their own that the sinks keep as JSON
            Map.entry(
                    "cisco-bng",
                    List.of(
                            "NAS-Port-Type=Virtual",
                            "NAS-Port-Id=0/1/0/100.200",
                            "Called-Station-Id=bng-01",
                            "Cisco.NAS-Port=0/1/0/100.200",
                            "Cisco.AVPair=connect-progress=Call Up",
                            "Cisco.AVPair=client-mac-address=0011.2233.4455",
                            "Cisco.AVPair=dhcp-client-id=01001122334455",
                            "Cisco.AVPair=dhcp-vendor-class=MSFT 5.0",
                            "Cisco.AVPair=parent-session-id=0000A1B2C3D4E5F6",
                            "Cisco.AVPair=nas-tx-speed=1000000000",
                            "Cisco.AVPair=nas-rx-speed=1000000000",
                            "Cisco.AVPair=ip:vrf-id=INTERNET",
                            "Cisco.AVPair=subscriber:service-name=INTERNET-100M",
                            "Cisco.AVPair=accounting-list=default",
                            "Cisco.AVPair=acct-policy-in=IN-100M",
                            "Cisco.AVPair=acct-policy-out=OUT-100M")),
            Map.entry(
                    "juniper-erx",
                    List.of(
                            "NAS-Port-Type=Ethernet",
                            "Unisphere.Virtual-Router-Name=default:default",
                            "Unisphere.Acct-Request-Reason=Periodic")),
            Map.entry(
                    "mikrotik",
                    List.of("NAS-Port-Type=Ethernet", "NAS-Port-Id=ether2", "Mikrotik.Rate-Limit=20M/100M")),
            Map.entry(
                    "huawei",
                    List.of("NAS-Port-Type=Ethernet", "Huawei.Input-Average-Rate=20480", "Huawei.Domain-Name=isp")),
            Map.entry(
                    "meraki",
                    List.of("NAS-Port-Type=Wireless-802.11", "Meraki.Device-Name=ap-1", "Meraki.Network-Name=HQ")),
            Map.entry("ruckus", List.of("NAS-Port-Type=Wireless-802.11", "Ruckus.SSID=Guest", "Ruckus.Wlan-Id=4")));

    private final PrintStream out;
    private final PrintStream err;

    RadClient(PrintStream out, PrintStream err) {
        this.out = out;
        this.err = err;
    }

    public static void main(String[] args) {
        System.exit(new RadClient(System.out, System.err).run(args));
    }

    int run(String[] args) {
        try {
            if (args.length == 0 || args[0].equals("--help") || args[0].equals("-h")) {
                out.println(usage());
                return args.length == 0 ? EXIT_USAGE : EXIT_OK;
            }
            Options options = Options.parse(args);
            return switch (options.command) {
                case "acct" -> acct(options);
                case "auth" -> auth(options);
                case "replay" -> replay(options);
                case "decode" -> decode(options);
                case "load" -> load(options);
                default -> throw new UsageException("unknown command " + options.command);
            };
        } catch (UsageException e) {
            err.println("radclient: " + e.getMessage());
            err.println(usage());
            return EXIT_USAGE;
        } catch (IOException e) {
            err.println("radclient: " + e.getMessage());
            return EXIT_TIMEOUT;
        }
    }

    private int acct(Options o) throws IOException {
        Dictionary dictionary = o.dictionary();
        PacketBuilder builder = new PacketBuilder(dictionary, o.identifier());
        builder.add("Acct-Status-Type", statusName(o.required("status")));
        builder.add("Acct-Session-Id", o.required("session-id"));
        if (o.has("user")) {
            builder.add("User-Name", o.value("user"));
        }
        builder.add("NAS-IP-Address", o.value("nas-ip", "127.0.0.1"));
        if (o.values("attr").stream().noneMatch(a -> a.trim().startsWith("Event-Timestamp="))) {
            // "now" unless given, e.g. an earlier one to replay a delayed Start
            builder.add("Event-Timestamp", Long.toString(System.currentTimeMillis() / 1000));
        }
        if (o.has("vendor")) {
            List<String> preset = VENDOR_PRESETS.get(o.value("vendor").toLowerCase(Locale.ROOT));
            if (preset == null) {
                throw new UsageException(
                        "unknown vendor preset " + o.value("vendor") + "; known: " + VENDOR_PRESETS.keySet());
            }
            preset.forEach(builder::add);
        }
        o.values("attr").forEach(builder::add);
        if (o.flag("message-authenticator")) {
            builder.messageAuthenticator();
        }
        byte[] secret = o.secret();
        return exchange(o, dictionary, builder.build(secret), secret);
    }

    private static Credentials.Method method(String name) {
        try {
            return Credentials.Method.parse(name);
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
    }

    private int auth(Options o) throws IOException {
        Dictionary dictionary = o.dictionary();
        String user = o.required("user");
        String password = o.required("password");
        Credentials.Method method = method(o.value("method", "pap"));
        byte[] requestAuthenticator = new byte[16];
        RANDOM.nextBytes(requestAuthenticator);
        byte[] secret = o.secret();
        PacketBuilder builder = new PacketBuilder(dictionary, RadiusCode.ACCESS_REQUEST, o.identifier());
        builder.authenticator(requestAuthenticator);
        builder.add("User-Name", user);
        try {
            new Credentials(RANDOM).write(builder.encoder(), requestAuthenticator, user, password, method, secret);
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
        builder.add("NAS-IP-Address", o.value("nas-ip", "127.0.0.1"));
        if (o.has("calling-station-id")) {
            builder.add("Calling-Station-Id", o.value("calling-station-id"));
        }
        o.values("attr").forEach(builder::add);
        builder.messageAuthenticator(); // RADIUS servers require it by default
        return exchange(o, dictionary, builder.build(secret), secret);
    }

    private int replay(Options o) throws IOException {
        Dictionary dictionary = o.dictionary();
        byte[] packet = readPacket(o.positional("file"));
        byte[] secret = o.secret();
        packet[1] = (byte) o.identifier(packet[1] & 0xFF);
        // re-sign so the packet authenticates with this secret; recompute Message-Authenticator if present
        RadiusPacket view = new RadiusPacket();
        UnsafeBuffer buffer = new UnsafeBuffer(packet);
        if (view.wrap(buffer, 0, packet.length) != DecodeStatus.OK) {
            throw new UsageException("not a valid RADIUS packet: " + view.status());
        }
        new RadiusAuthenticator()
                .signAccountingRequest(buffer, 0, view.length(), view.messageAuthenticatorOffset(), secret);
        return exchange(o, dictionary, packet, secret);
    }

    /** Hex digits as printed or pasted: spaces, line breaks and {@code #} comments in between are ignored. */
    static byte[] hex(String text) {
        return Units.hex(text.replaceAll("(?m)#.*$", "").replaceAll("\\s+", ""), -1);
    }

    private int decode(Options o) throws IOException {
        Dictionary dictionary = o.dictionary();
        String source = o.positional("packet");
        byte[] packet = Files.exists(Path.of(source)) ? readPacket(source) : hex(source);
        RadiusPacket view = new RadiusPacket();
        DecodeStatus status = view.wrap(new UnsafeBuffer(packet), 0, packet.length);
        if (status != DecodeStatus.OK) {
            err.println("invalid packet: " + status);
            return EXIT_BAD_RESPONSE;
        }
        if (o.flag("fixture")) {
            out.print(new FixtureWriter(dictionary, o.flag("anonymise"))
                    .write(view, o.value("comment", "<vendor, device, software version>: <event>")));
        } else {
            out.print(new PacketPrinter(dictionary).print(view));
        }
        return EXIT_OK;
    }

    private int load(Options o) throws IOException {
        Transport transport = transport(o);
        int defaultPort = transport.secure() ? 2083 : 1813;
        List<InetSocketAddress> servers = new ArrayList<>();
        for (String server : Units.list(o.required("server"))) {
            servers.add(Options.parse(new String[] {"load", "--server", server}).server(defaultPort));
        }
        EapLoad.Settings eap = eapLoad(o, servers, transport);
        AccessLoad.Settings access = eap == null ? accessLoad(o, servers, transport) : null;
        int sessions = o.has("sessions") ? Integer.parseInt(o.value("sessions")) : 1000;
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
                .nas(o.has("nas") ? Integer.parseInt(o.value("nas")) : 10)
                .sessions(sessions)
                .rate(o.has("rate") ? Integer.parseInt(o.value("rate")) : 1000)
                .duration(o.duration("duration", Duration.ofSeconds(60)))
                .interim(o.duration("interim", Duration.ofSeconds(10)))
                .timeout(o.timeout())
                .retries(o.retries())
                .retryOtherServer(o.flag("retry-other-server"))
                .stopAtEnd(!o.flag("no-stop"))
                .ackLog(o.has("ack-log") ? Path.of(o.value("ack-log")) : null)
                .firstSession(o.has("first-session") ? Integer.parseInt(o.value("first-session")) : 0)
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
                return EXIT_TIMEOUT;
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
        return result.failed() == 0 && accessOk ? EXIT_OK : EXIT_TIMEOUT;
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
            List<String> preset = VENDOR_PRESETS.get(name.toLowerCase(Locale.ROOT));
            if (preset == null) {
                throw new UsageException("unknown vendor preset " + name + "; known: " + VENDOR_PRESETS.keySet());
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
        int threads;
        try {
            threads = Integer.parseInt(o.value("eap-threads", "32"));
        } catch (NumberFormatException e) {
            throw new UsageException("--eap-threads must be a number");
        }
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
                servers.add(
                        Options.parse(new String[] {"load", "--server", server}).server(radsec ? 2083 : 1812));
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
                methods.add(method(m));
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
        int rate;
        try {
            rate = Integer.parseInt(o.value("access-rate"));
        } catch (NumberFormatException e) {
            throw new UsageException("--access-rate must be a number");
        }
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
        int connections;
        try {
            connections = Integer.parseInt(o.value("connections", "2"));
        } catch (NumberFormatException e) {
            throw new UsageException("--connections must be a number");
        }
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

    private int exchange(Options o, Dictionary dictionary, byte[] request, byte[] secret) throws IOException {
        PacketPrinter printer = new PacketPrinter(dictionary);
        RadiusPacket requestView = new RadiusPacket();
        requestView.wrap(new UnsafeBuffer(request), 0, request.length);
        out.print("Sending " + printer.print(requestView));

        UdpExchange.Result result = UdpExchange.send(o.server(), request, o.retries(), o.timeout());
        if (result == null) {
            err.println("No response after " + (o.retries() + 1) + " attempt(s)");
            return EXIT_TIMEOUT;
        }
        RadiusPacket response = new RadiusPacket();
        DecodeStatus status = response.wrap(new UnsafeBuffer(result.response()), 0, result.response().length);
        if (status != DecodeStatus.OK) {
            err.println("Invalid response: " + status);
            return EXIT_BAD_RESPONSE;
        }
        out.print("Received " + printer.print(response));
        RadiusAuthenticator authenticator = new RadiusAuthenticator();
        boolean authentic = authenticator.verifyResponse(
                response, requestView.buffer(), requestView.authenticatorOffset(), secret, false);
        out.printf(
                "Response authenticator %s, attempt %d, %d ms%n",
                authentic ? "OK" : "INVALID",
                result.attempts(),
                result.elapsed().toMillis());
        if (!authentic) {
            return EXIT_BAD_RESPONSE;
        }
        if (requestView.code() == RadiusCode.ACCESS_REQUEST) {
            return switch (response.code()) {
                case RadiusCode.ACCESS_ACCEPT -> EXIT_OK;
                case RadiusCode.ACCESS_REJECT, RadiusCode.ACCESS_CHALLENGE -> EXIT_NOT_ACCEPTED;
                default -> EXIT_BAD_RESPONSE;
            };
        }
        if (response.code() != RadiusCode.ACCOUNTING_RESPONSE) {
            return EXIT_BAD_RESPONSE;
        }
        return EXIT_OK;
    }

    static String statusName(String status) {
        return switch (status.toLowerCase(Locale.ROOT)) {
            case "start" -> "Start";
            case "stop" -> "Stop";
            case "interim", "interim-update", "alive" -> "Interim-Update";
            case "on", "accounting-on" -> "Accounting-On";
            case "off", "accounting-off" -> "Accounting-Off";
            default -> throw new UsageException("unknown status " + status + " (start|interim|stop|on|off)");
        };
    }

    /** Reads the {@code packet:} line of a fixture, or a file containing only hex. */
    static byte[] readPacket(String file) throws IOException {
        try {
            return RecordedPacket.read(Path.of(file));
        } catch (IllegalArgumentException e) {
            throw new UsageException(e.getMessage());
        }
    }

    static String usage() {
        return """
                usage:
                  radclient acct   --server host:port --secret s --status start|interim|stop|on|off --session-id id
                                   [--vendor aruba|cisco|huawei|juniper|juniper-erx|meraki|mikrotik|mikrotik-hotspot|open-mesh|ruckus|ubiquiti] [--user name] [--nas-ip addr]
                                   [--attr Name=Value]... [--message-authenticator]
                                   [--id n] [--retries 3] [--timeout 3s] [--dictionary-dir dir]
                  radclient auth   --server host[:1812] --secret s --user name --password p [--method pap|chap|mschapv2]
                                   [--nas-ip addr] [--calling-station-id id] [--attr Name=Value]...
                                   [--id n] [--retries 3] [--timeout 3s] [--dictionary-dir dir]
                  radclient replay <file.fixture|file.hex> --server host:port --secret s [--id n] [--retries n] [--timeout 3s]
                  radclient decode <file.fixture|file.hex|hex> [--dictionary-dir dir]
                                   [--fixture [--anonymise] [--comment text]]  (print as a vendor fixture)
                  radclient load   --server host:port[,host:port...] --secret s [--nas 10] [--sessions 1000]
                                   [--rate 1000] [--duration 60s] [--interim 10s] [--timeout 3s] [--retries 3]
                                   [--retry-other-server] [--no-stop] [--ack-log acks.csv]
                                   [--first-session 0]  (number sessions from here; parallel generators)
                   [--vendor cisco-bng,mikrotik,...]  (each NAS adds a vendor preset's attributes, round-robin)
                                   [--shared-session-ids]  (same Acct-Session-Ids on every simulated NAS)
                                   [--access-rate n [--auth-server host:port,...] [--auth-users a,b] [--auth-password p]
                                    [--auth-methods pap,chap,mschapv2] [--reject-ratio 0.05]]  (Access-Requests too)
                    [--auth-methods eap-tls,peap,ttls,teap --tls-ca ca.pem [--tls-cert c.pem --tls-key k.pem]
                     [--eap-threads 32] [--eap-resume] [--eap-tls-identity name]]  (EAP logins instead, over UDP)
                                   [--transport udp|tcp|radsec|dtls [--connections 2]  (long-lived links per server in all)
                                    [--tls-cert c.pem --tls-key k.pem --tls-ca ca.pem]  (RadSec, DTLS: port 2083 by default)
                                    [--reconnect-at 30s]]  (every connection closed and reopened at once: a storm)
                exit codes: 0 verified Accounting-Response or Access-Accept, 1 no response, 2 bad response,
                            3 Access-Reject or Access-Challenge, 64 usage error""";
    }

    /** Minimal {@code --key value} / {@code --flag} parser. */
    static final class Options {
        final String command;
        private final List<String> positional = new ArrayList<>();
        private final Map<String, List<String>> values = new java.util.HashMap<>();

        private static final List<String> FLAGS = List.of(
                "message-authenticator",
                "retry-other-server",
                "no-stop",
                "fixture",
                "anonymise",
                "shared-session-ids",
                "eap-resume");

        private Options(String command) {
            this.command = command;
        }

        static Options parse(String[] args) {
            Options o = new Options(args[0]);
            for (int i = 1; i < args.length; i++) {
                String arg = args[i];
                if (arg.startsWith("--")) {
                    String key = arg.substring(2);
                    if (FLAGS.contains(key)) {
                        o.values.computeIfAbsent(key, k -> new ArrayList<>()).add("true");
                    } else {
                        if (i + 1 >= args.length) {
                            throw new UsageException(arg + " needs a value");
                        }
                        o.values.computeIfAbsent(key, k -> new ArrayList<>()).add(args[++i]);
                    }
                } else {
                    o.positional.add(arg);
                }
            }
            return o;
        }

        boolean has(String key) {
            return values.containsKey(key);
        }

        boolean flag(String key) {
            return has(key);
        }

        String value(String key) {
            List<String> list = values.get(key);
            return list == null ? null : list.get(list.size() - 1);
        }

        String value(String key, String fallback) {
            return has(key) ? value(key) : fallback;
        }

        List<String> values(String key) {
            return values.getOrDefault(key, List.of());
        }

        String required(String key) {
            if (!has(key)) {
                throw new UsageException("--" + key + " is required");
            }
            return value(key);
        }

        String positional(String name) {
            if (positional.isEmpty()) {
                throw new UsageException("missing <" + name + ">");
            }
            return positional.get(0);
        }

        byte[] secret() {
            return required("secret").getBytes(StandardCharsets.UTF_8);
        }

        InetSocketAddress server() {
            return server(command.equals("auth") ? 1812 : 1813);
        }

        InetSocketAddress server(int defaultPort) {
            String server = required("server");
            int colon = server.lastIndexOf(':');
            if (colon <= 0) {
                return new InetSocketAddress(server, defaultPort);
            }
            try {
                return new InetSocketAddress(server.substring(0, colon), Integer.parseInt(server.substring(colon + 1)));
            } catch (NumberFormatException e) {
                throw new UsageException("invalid server " + server);
            }
        }

        int identifier() {
            return identifier(ThreadLocalRandom.current().nextInt(256));
        }

        int identifier(int fallback) {
            int id = has("id") ? parseInt("id") : fallback;
            if (id < 0 || id > 255) {
                throw new UsageException("--id must be 0..255");
            }
            return id;
        }

        int retries() {
            return has("retries") ? parseInt("retries") : 3;
        }

        Duration timeout() {
            return duration("timeout", Duration.ofSeconds(3));
        }

        /** A duration as in the settings ({@code 250ms}, {@code 10s}, {@code 5m}); a bare number is seconds. */
        Duration duration(String key, Duration fallback) {
            if (!has(key)) {
                return fallback;
            }
            try {
                return Units.duration(value(key), ChronoUnit.SECONDS);
            } catch (IllegalArgumentException e) {
                throw new UsageException("--" + key + ": " + e.getMessage());
            }
        }

        Dictionary dictionary() {
            DictionaryLoader.Builder builder = DictionaryLoader.builder().addBundledFreeRadius(ParseMode.LENIENT);
            for (String dir : values("dictionary-dir")) {
                builder.addDirectory(Path.of(dir), ParseMode.LENIENT);
            }
            return builder.load();
        }

        private int parseInt(String key) {
            try {
                return Integer.parseInt(value(key));
            } catch (NumberFormatException e) {
                throw new UsageException("--" + key + " must be a number");
            }
        }
    }
}

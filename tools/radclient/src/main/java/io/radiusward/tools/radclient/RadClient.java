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
import io.radiusward.units.Units;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;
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
 * radclient tacacs login|author|acct|load --server host[:port] (--key k | --tls-ca ca.pem [--tls-cert c --tls-key k])
 *                  --user name [--password p] [--method pap|chap|mschap|mschapv2|ascii [--code c]] [--enable 15] [--arg a=v]...
 * </pre>
 *
 * <p>Exit codes: 0 verified Accounting-Response or Access-Accept (TACACS+: PASS, PASS_ADD, PASS_REPL, SUCCESS),
 * 1 no response, 2 invalid or unauthentic response, 3 Access-Reject or Access-Challenge (TACACS+: anything else),
 * 64 usage error.
 */
public final class RadClient {

    static final java.security.SecureRandom RANDOM = new java.security.SecureRandom();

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
                case "load" -> new LoadCommand(out, err).run(options);
                case "tacacs" -> new TacacsCommand(out).run(options);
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
        byte[] secret = secret(o);
        return exchange(o, dictionary, builder.build(secret), secret);
    }

    /**
     * The shared secret: {@code --secret}, or over RadSec {@code radsec}, the one RFC 6614 §2.3 has every RadSec peer
     * use inside TLS unless both sides agree on another.
     */
    static byte[] secret(Options o) {
        if (!o.has("secret") && "radsec".equals(o.value("transport", "udp"))) {
            return "radsec".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        }
        return o.secret();
    }

    static Credentials.Method method(String name) {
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
        byte[] secret = secret(o);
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
        byte[] secret = secret(o);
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

    private int exchange(Options o, Dictionary dictionary, byte[] request, byte[] secret) throws IOException {
        PacketPrinter printer = new PacketPrinter(dictionary);
        RadiusPacket requestView = new RadiusPacket();
        requestView.wrap(new UnsafeBuffer(request), 0, request.length);
        out.print("Sending " + printer.print(requestView));

        Transport transport = LoadCommand.transport(o);
        UdpExchange.Result result;
        if (transport.kind() == Transport.Kind.UDP) {
            result = UdpExchange.send(o.server(), request, o.retries(), o.timeout());
            if (result == null) {
                err.println("No response after " + (o.retries() + 1) + " attempt(s)");
                return EXIT_TIMEOUT;
            }
        } else if (transport.kind() == Transport.Kind.DTLS) {
            throw new UsageException("--transport dtls is for radclient load only; use udp, tcp or radsec");
        } else {
            boolean radsec = transport.kind() == Transport.Kind.RADSEC;
            InetSocketAddress server =
                    o.server(radsec ? 2083 : (requestView.code() == RadiusCode.ACCESS_REQUEST ? 1812 : 1813));
            result = StreamExchange.send(server, request, o.timeout(), transport.tls());
            if (result == null) {
                err.println("No response within " + o.timeout().toMillis() + " ms over " + (radsec ? "RadSec" : "TCP"));
                return EXIT_TIMEOUT;
            }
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
                  acct, auth and replay also take [--transport udp|tcp|radsec]  (one connection, no retransmission;
                                   RadSec: --tls-ca ca.pem [--tls-cert c.pem --tls-key k.pem], port 2083, secret radsec unless --secret)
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
                  radclient tacacs login|author|acct --server host[:port] --user name
                                   (--key k  (plain TACACS+, port 49) | --tls-ca ca.pem [--tls-cert c.pem --tls-key k.pem]  (TLS, port 300))
                                   [--password p [--method pap|chap|mschap|mschapv2|ascii [--code 123456]] [--enable level]]  (login)
                                   [--arg name=value]...  (author, acct)  [--acct start|stop|watchdog]
                                   [--port tty0] [--remote-address addr] [--timeout 5s]
                  radclient tacacs load    --server host[:port] (--key k | --tls-ca ...) [--tasks 100] [--watchdogs 1]
                                   [--connections 4] [--rate 0] [--retries 3] [--user load] [--task-prefix load-<ms>] [--start-time <s>]
                                   [--ack-log acks.csv]  (accounting tasks: START, WATCHDOGs, STOP; for verify-export)
                exit codes: 0 verified Accounting-Response or Access-Accept (TACACS+: PASS, PASS_ADD, PASS_REPL, SUCCESS),
                            1 no response, 2 bad response, 3 Access-Reject or Access-Challenge (TACACS+: anything else),
                            64 usage error""";
    }
}

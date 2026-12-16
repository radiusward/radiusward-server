/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.radius;

import static io.radiusward.radius.codec.attributes.Ietf.MESSAGE_AUTHENTICATOR;

import io.radiusward.export.AccountingSink;
import io.radiusward.export.Batch;
import io.radiusward.export.ExportEvent;
import io.radiusward.export.SinkContext;
import io.radiusward.export.StorageMode;
import io.radiusward.radius.codec.DecodeStatus;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.units.Pem;
import io.radiusward.units.Units;
import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * Forwards the committed accounting of proxied realms to their home servers (ADR 0037): {@code sink.<name>.type =
 * radius}. The cluster has already committed and answered every event; this sink sends it on as an
 * Accounting-Request — its original attributes, Acct-Delay-Time raised by the time it spent with us, a new
 * Message-Authenticator for the home server's secret — and counts a batch written only when every request in it is
 * acknowledged. A home server that is down makes the exporter keep the batch and try again: nothing is lost, and the
 * NAS was never kept waiting.
 *
 * <p>Settings: {@code realms} (the realms to forward, {@code *} for every one), {@code virtual-servers} (whose events,
 * {@code default} unless set, {@code *} for all: ADR 0074), {@code servers} ({@code host[:port]},
 * tried in order), {@code secret}, {@code transport} ({@code udp} or {@code tls}: RadSec, with {@code tls.certificate},
 * {@code tls.key}, {@code tls.ca}, {@code tls.name}), {@code timeout}, {@code retries}, {@code strip}; {@code mode} must
 * be {@code sessions+events}. One exporter at a time forwards (the sink's lease); after a failover the last batch may
 * reach the home server again, as RADIUS accounting allows.
 */
public final class RadiusSink implements AccountingSink {

    static final int ACCOUNTING_REQUEST = 4;
    static final int ACCOUNTING_RESPONSE = 5;
    private static final int WINDOW = 256;

    private ForwardedRequest forwarding;
    private List<InetSocketAddress> servers;
    private byte[] secret;
    private boolean tls;
    private SSLContext tlsContext;
    private String tlsName;
    private Duration timeout;
    private int retries;
    private final RadiusAuthenticator authenticator = new RadiusAuthenticator();
    private final SecureRandom random = new SecureRandom();
    private DatagramSocket socket;
    private SSLSocket connection;
    private int connectedTo = -1;
    private long forwarded;

    @Override
    public void open(SinkContext context) throws Exception {
        if (context.mode() != StorageMode.SESSIONS_AND_EVENTS) {
            throw new IllegalArgumentException(
                    "sink." + context.name() + ".mode: sessions+events (the radius sink forwards events)");
        }
        List<String> realms = Units.list(context.required("realms")).stream()
                .map(r -> r.toLowerCase(Locale.ROOT))
                .toList();
        tls = switch (context.setting("transport", "udp").trim()) {
            case "udp" -> false;
            case "tls" -> true;
            default -> throw new IllegalArgumentException("sink." + context.name() + ".transport: udp or tls");
        };
        int defaultPort = tls ? 2083 : 1813;
        servers = new ArrayList<>();
        for (String server : Units.list(context.required("servers"))) {
            int colon = server.lastIndexOf(':');
            boolean port = colon > 0 && server.indexOf(':') == colon;
            int number;
            try {
                number = port ? Units.port(server.substring(colon + 1)) : defaultPort;
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("sink." + context.name() + ".servers: " + e.getMessage());
            }
            servers.add(
                    new InetSocketAddress(InetAddress.getByName(port ? server.substring(0, colon) : server), number));
        }
        String secretText = context.setting("secret", tls ? "radsec" : "");
        if (secretText.isEmpty()) {
            throw new IllegalArgumentException("sink." + context.name() + ".secret is required over UDP");
        }
        secret = secretText.getBytes(StandardCharsets.UTF_8);
        timeout = context.duration("timeout", "3s", java.time.temporal.ChronoUnit.SECONDS); // a bare number: seconds
        retries = context.integer("retries", 2, 0, 10);
        forwarding = new ForwardedRequest(
                realms,
                Units.list(context.setting("virtual-servers", "default")),
                context.bool("strip", false),
                System::currentTimeMillis);
        if (tls) {
            tlsContext = Pem.clientContext(
                    "TLS",
                    path(context.setting("tls.certificate", "")),
                    path(context.setting("tls.key", "")),
                    Path.of(context.required("tls.ca")));
            String name = context.setting("tls.name", "").trim();
            tlsName = name.isEmpty() ? null : name;
        } else {
            socket = new DatagramSocket();
        }
    }

    @Override
    public CheckpointStyle checkpointStyle() {
        return CheckpointStyle.IDEMPOTENT_REPLAY;
    }

    @Override
    public long storedPosition() {
        return -1; // the cluster's checkpoint for this sink is where forwarding resumes
    }

    @Override
    public void write(Batch batch) throws Exception {
        List<byte[]> requests = new ArrayList<>();
        for (ExportEvent e : batch.events()) {
            if (forwarding.forwarded(e)) {
                requests.add(forwarding.attributes(e));
            }
        }
        for (int from = 0; from < requests.size(); from += WINDOW) {
            List<byte[]> window = requests.subList(from, Math.min(requests.size(), from + WINDOW));
            IOException last = null;
            boolean done = false;
            for (int s = 0; s < servers.size() && !done; s++) {
                try {
                    done = tls ? sendTls(window, s) : sendUdp(window, servers.get(s));
                } catch (IOException ex) {
                    last = ex;
                    closeConnection();
                }
            }
            if (!done) {
                throw new IOException("no home server acknowledged the accounting", last);
            }
        }
        forwarded += requests.size();
    }

    long forwardedCount() {
        return forwarded;
    }

    /** An Accounting-Request with these attributes, identifier and a Message-Authenticator, signed. */
    private byte[] request(byte[] attributes, int identifier) {
        int length = RadiusPacket.HEADER_LENGTH + 18 + attributes.length;
        UnsafeBuffer p = new UnsafeBuffer(new byte[length]);
        p.putByte(0, (byte) ACCOUNTING_REQUEST);
        p.putByte(1, (byte) identifier);
        p.putShort(2, (short) length, ByteOrder.BIG_ENDIAN);
        p.putByte(20, (byte) MESSAGE_AUTHENTICATOR);
        p.putByte(21, (byte) 18);
        p.putBytes(38, attributes);
        authenticator.signAccountingRequest(p, 0, length, 20, secret);
        return p.byteArray();
    }

    /** Sends a window over UDP, resending what stays unanswered; whether every request was acknowledged. */
    private boolean sendUdp(List<byte[]> window, InetSocketAddress server) throws IOException {
        byte[][] packets = new byte[window.size()][];
        int base = random.nextInt(256);
        for (int i = 0; i < packets.length; i++) {
            packets[i] = request(window.get(i), (base + i) & 0xFF);
        }
        boolean[] acked = new boolean[packets.length];
        int open = packets.length;
        byte[] buffer = new byte[RadiusPacket.MAX_LENGTH];
        RadiusPacket response = new RadiusPacket();
        for (int attempt = 0; attempt <= retries && open > 0; attempt++) {
            for (int i = 0; i < packets.length; i++) {
                if (!acked[i]) {
                    socket.send(new DatagramPacket(packets[i], packets[i].length, server));
                }
            }
            long deadline = System.nanoTime() + timeout.toNanos();
            while (open > 0) {
                long left = (deadline - System.nanoTime()) / 1_000_000L;
                if (left <= 0) {
                    break;
                }
                socket.setSoTimeout((int) Math.max(1, left));
                DatagramPacket in = new DatagramPacket(buffer, buffer.length);
                try {
                    socket.receive(in);
                } catch (SocketTimeoutException e) {
                    break;
                }
                if (!in.getAddress().equals(server.getAddress())) {
                    continue;
                }
                int i = acknowledged(response, buffer, in.getLength(), packets, base);
                if (i >= 0 && !acked[i]) {
                    acked[i] = true;
                    open--;
                }
            }
        }
        return open == 0;
    }

    /** The index of the request a valid Accounting-Response answers, or -1. */
    private int acknowledged(RadiusPacket response, byte[] buffer, int length, byte[][] packets, int base) {
        if (response.wrap(new UnsafeBuffer(buffer), 0, length) != DecodeStatus.OK
                || response.code() != ACCOUNTING_RESPONSE) {
            return -1;
        }
        int i = (response.identifier() - base) & 0xFF;
        if (i >= packets.length) {
            return -1;
        }
        UnsafeBuffer request = new UnsafeBuffer(packets[i]);
        if (!authenticator.verifyResponse(response, request, 4, secret, false)) {
            return -1;
        }
        return i;
    }

    /** Sends a window over RadSec: written once (RFC 6613), every answer awaited; whether all were acknowledged. */
    private boolean sendTls(List<byte[]> window, int server) throws IOException {
        if (connection == null || connection.isClosed() || connectedTo != server) {
            closeConnection();
            connection = connect(servers.get(server));
            connectedTo = server;
        }
        byte[][] packets = new byte[window.size()][];
        int base = random.nextInt(256);
        OutputStream out = connection.getOutputStream();
        for (int i = 0; i < packets.length; i++) {
            packets[i] = request(window.get(i), (base + i) & 0xFF);
            out.write(packets[i]);
        }
        out.flush();
        boolean[] acked = new boolean[packets.length];
        int open = packets.length;
        connection.setSoTimeout((int) (timeout.toMillis() * (retries + 1)));
        DataInputStream in = new DataInputStream(connection.getInputStream());
        byte[] buffer = new byte[RadiusPacket.MAX_LENGTH];
        RadiusPacket response = new RadiusPacket();
        while (open > 0) {
            in.readFully(buffer, 0, 4);
            int length = ((buffer[2] & 0xFF) << 8) | (buffer[3] & 0xFF);
            if (length < RadiusPacket.HEADER_LENGTH || length > RadiusPacket.MAX_LENGTH) {
                throw new IOException("malformed packet from the home server");
            }
            in.readFully(buffer, 4, length - 4);
            int i = acknowledged(response, buffer, length, packets, base);
            if (i >= 0 && !acked[i]) {
                acked[i] = true;
                open--;
            }
        }
        return true;
    }

    private SSLSocket connect(InetSocketAddress server) throws IOException {
        SSLSocket s = (SSLSocket) tlsContext.getSocketFactory().createSocket();
        try {
            SSLParameters params = s.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            String name = tlsName != null ? tlsName : server.getHostString();
            if (!Character.isDigit(name.charAt(0)) && name.indexOf(':') < 0) {
                params.setServerNames(List.of(new javax.net.ssl.SNIHostName(name)));
            }
            s.setSSLParameters(params);
            s.connect(server, (int) timeout.toMillis()); // the certificate must carry the SNI name (tls.name)
            s.startHandshake();
            return s;
        } catch (IOException | RuntimeException e) {
            s.close(); // a refused connection or a failed handshake leaves no socket behind
            throw e;
        }
    }

    private void closeConnection() {
        if (connection != null) {
            try {
                connection.close();
            } catch (IOException e) {
                // closing anyway
            }
        }
        connection = null;
        connectedTo = -1;
    }

    private static Path path(String value) {
        return value.isBlank() ? null : Path.of(value.trim());
    }

    /** A TLS client context: our certificate and PKCS#8 key (PEM, optional) and the CAs the server must chain to. */
    @Override
    public void close() {
        closeConnection();
        if (socket != null) {
            socket.close();
        }
    }
}

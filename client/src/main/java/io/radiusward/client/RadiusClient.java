/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.client;

import io.radiusward.radius.codec.DecodeStatus;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.net.PortUnreachableException;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Arrays;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * A RADIUS client for development and tests, behaving as a NAS: it sends a request, sends it again when no answer
 * comes in time, and accepts only an answer with the request's identifier whose Response Authenticator (and
 * Message-Authenticator, if present) verifies with the shared secret; anything else is ignored, as a NAS ignores it.
 *
 * <p>Over UDP ({@link #udp}), over plain TCP ({@link #tcp}, RFC 6613) or over RadSec, TLS over TCP ({@link #radsec},
 * RFC 6614). A stream is reliable, so a request is never sent twice on one connection: when no answer comes, the
 * connection is closed and the request sent again on a new one (RFC 6613 §2.6.1). Connecting, and a TLS handshake
 * the server refuses, fail with an {@link UncheckedIOException}; a connection the server closes is no answer.
 *
 * <pre>{@code
 * try (RadiusClient client = RadiusClient.udp("127.0.0.1", 1812, "testing123")) {
 *     Response r = client.pap("alice", "secret").orElseThrow();
 *     assert r.isAccept();
 * }
 * }</pre>
 *
 * <p>One socket (one connection, over a stream) for the client's lifetime, so every request comes from the same
 * address and port. Not thread-safe: one client per thread.
 */
public final class RadiusClient implements AutoCloseable {

    /** The shared secret of RadSec unless the server sets another (RFC 6614 §2.3). */
    public static final String RADSEC_SECRET = "radsec";

    private final InetSocketAddress server;
    private final byte[] secret;
    private final Link link;
    private final AtomicInteger identifier = new AtomicInteger();
    private Duration timeout = Duration.ofSeconds(3);
    private int retries = 2;

    private RadiusClient(InetSocketAddress server, byte[] secret, Link link) {
        this.server = server;
        this.secret = secret.clone();
        this.link = link;
    }

    /** A client of the RADIUS server at {@code server} over UDP with this shared secret. */
    public static RadiusClient udp(InetSocketAddress server, byte[] secret) {
        return new RadiusClient(server, secret, new Datagrams(server));
    }

    public static RadiusClient udp(String host, int port, String secret) {
        return udp(new InetSocketAddress(host, port), secret.getBytes(StandardCharsets.UTF_8));
    }

    /** A client over plain TCP (RFC 6613) with this shared secret; it connects on the first request. */
    public static RadiusClient tcp(InetSocketAddress server, byte[] secret) {
        return new RadiusClient(server, secret, new Stream(server, null));
    }

    public static RadiusClient tcp(String host, int port, String secret) {
        return tcp(new InetSocketAddress(host, port), secret.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * A client over RadSec (RFC 6614) with the secret {@code radsec}; {@code tls} holds its client certificate and the
     * CA it trusts the server by. It connects on the first request.
     */
    public static RadiusClient radsec(InetSocketAddress server, javax.net.ssl.SSLContext tls) {
        return radsec(server, tls, RADSEC_SECRET.getBytes(StandardCharsets.US_ASCII));
    }

    /** As above with another shared secret, for a server that sets one. */
    public static RadiusClient radsec(InetSocketAddress server, javax.net.ssl.SSLContext tls, byte[] secret) {
        return new RadiusClient(server, secret, new Stream(server, java.util.Objects.requireNonNull(tls, "tls")));
    }

    /** How long to wait for an answer before sending again (default 3 s). */
    public RadiusClient timeout(Duration timeout) {
        if (timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("timeout must be positive");
        }
        this.timeout = timeout;
        return this;
    }

    /** How many times to send again after the first attempt (default 2, so 3 attempts). */
    public RadiusClient retries(int retries) {
        if (retries < 0) {
            throw new IllegalArgumentException("retries must not be negative");
        }
        this.retries = retries;
        return this;
    }

    public InetSocketAddress server() {
        return server;
    }

    /** The next identifier, 0 to 255 and around again. */
    public int nextIdentifier() {
        return identifier.getAndIncrement() & 0xFF;
    }

    /** An Access-Request with the next identifier and the client's secret, to fill and {@link #send(PacketBuilder)}. */
    public PacketBuilder accessRequest() {
        return PacketBuilder.accessRequest(nextIdentifier()).secret(secret);
    }

    /** An Accounting-Request with the next identifier and the client's secret. */
    public PacketBuilder accountingRequest() {
        return PacketBuilder.accountingRequest(nextIdentifier()).secret(secret);
    }

    /** A PAP login with Message-Authenticator (RADIUS servers require it by default). */
    public Optional<Response> pap(String user, String password) {
        return send(accessRequest().messageAuthenticator().attribute(1, user).password(password));
    }

    /** A CHAP login with Message-Authenticator. */
    public Optional<Response> chap(String user, String password) {
        return send(accessRequest().messageAuthenticator().attribute(1, user).chap(password));
    }

    /** An MS-CHAPv2 login with Message-Authenticator. */
    public Optional<Response> msChapV2(String user, String password) {
        return send(accessRequest().messageAuthenticator().attribute(1, user).msChapV2(user, password));
    }

    /**
     * An EAP login as a device runs it through a NAS: Access-Requests with EAP-Message and the server's State until an
     * Access-Accept or Access-Reject ({@link EapLogin} says the method and credentials).
     */
    public EapResult eap(EapLogin login) {
        return new EapSupplicant(this, secret, login).run();
    }

    /** Status-Server (RFC 5997): whether the server is there, without a login. */
    public Optional<Response> statusServer() {
        return send(PacketBuilder.statusServer(nextIdentifier())
                .messageAuthenticator()
                .secret(secret));
    }

    /** Sends an accounting event (or the NAS's retransmission of one, {@link AccountingEvent#delay}). */
    public Optional<Response> send(AccountingEvent event) {
        return send(event.build(nextIdentifier(), secret));
    }

    /**
     * Sends a recorded Accounting-, CoA- or Disconnect-Request again ({@link RecordedPacket}): with the next identifier
     * and signed with the client's secret, its attributes unchanged. Access-Requests cannot be replayed: their
     * password was hidden with the recording's secret.
     */
    public Optional<Response> replay(byte[] recorded) {
        RadiusPacket view = new RadiusPacket();
        byte[] packet = recorded.clone();
        UnsafeBuffer buffer = new UnsafeBuffer(packet);
        if (view.wrap(buffer, 0, packet.length) != DecodeStatus.OK) {
            throw new IllegalArgumentException("not a RADIUS packet: " + view.status());
        }
        int code = view.code();
        if (code != RadiusCode.ACCOUNTING_REQUEST
                && code != RadiusCode.COA_REQUEST
                && code != RadiusCode.DISCONNECT_REQUEST) {
            throw new IllegalArgumentException(
                    "only Accounting-, CoA- and Disconnect-Requests can be replayed, not code " + code);
        }
        packet[1] = (byte) nextIdentifier();
        new RadiusAuthenticator()
                .signAccountingRequest(buffer, 0, view.length(), view.messageAuthenticatorOffset(), secret);
        return send(Arrays.copyOf(packet, view.length()));
    }

    /** Builds {@code request} (with the client's secret unless it has its own) and {@link #send(byte[]) sends} it. */
    public Optional<Response> send(PacketBuilder request) {
        if (!request.hasSecret()) {
            request.secret(secret);
        }
        return send(request.build());
    }

    /**
     * Sends {@code request} and waits for its verified answer, sending it again after each {@link #timeout} up to
     * {@link #retries} times; empty if none came.
     */
    public Optional<Response> send(byte[] request) {
        long start = System.nanoTime();
        UnsafeBuffer requestBuffer = new UnsafeBuffer(request);
        RadiusPacket answer = new RadiusPacket();
        RadiusAuthenticator authenticator = new RadiusAuthenticator();
        try {
            for (int attempt = 1; attempt <= retries + 1; attempt++) {
                link.write(request);
                long deadline = System.nanoTime() + timeout.toNanos();
                long remaining;
                while ((remaining = deadline - System.nanoTime()) > 0) {
                    byte[] bytes = link.read(remaining);
                    if (bytes == Link.GONE) {
                        break; // the server closed the connection: no answer on it
                    }
                    if (bytes == null || (bytes[1] & 0xFF) != (request[1] & 0xFF)) {
                        continue; // nothing, or a late answer to an earlier request
                    }
                    if (answer.wrap(new UnsafeBuffer(bytes), 0, bytes.length) == DecodeStatus.OK
                            && authenticator.verifyResponse(answer, requestBuffer, 4, secret, false)) {
                        return Optional.of(new Response(bytes, attempt, Duration.ofNanos(System.nanoTime() - start)));
                    }
                }
                link.retry(); // a stream sends again only on a new connection
            }
            return Optional.empty();
        } catch (IOException e) {
            throw new UncheckedIOException("sending to " + server, e);
        }
    }

    @Override
    public void close() {
        try {
            link.close();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** How packets reach the server and come back: datagrams, or a stream connection. */
    private interface Link extends java.io.Closeable {

        /** What {@link #read} returns when the server closed the connection. */
        byte[] GONE = new byte[0];

        void write(byte[] request) throws IOException;

        /** The next packet within {@code nanos}; {@code null} for none, {@link #GONE} when the connection ended. */
        byte[] read(long nanos) throws IOException;

        /** Before the request is sent again: nothing for datagrams, a new connection for a stream. */
        void retry() throws IOException;
    }

    /** One UDP socket for the client's lifetime. */
    private static final class Datagrams implements Link {
        private final DatagramChannel channel;
        private final Selector selector;
        private final ByteBuffer receive = ByteBuffer.allocate(RadiusPacket.MAX_LENGTH);

        Datagrams(InetSocketAddress server) {
            try {
                this.channel = DatagramChannel.open();
                channel.configureBlocking(false);
                channel.connect(server);
                this.selector = Selector.open();
                channel.register(selector, SelectionKey.OP_READ);
            } catch (IOException e) {
                throw new UncheckedIOException("cannot open a UDP socket to " + server, e);
            }
        }

        @Override
        public void write(byte[] request) throws IOException {
            channel.write(ByteBuffer.wrap(request));
        }

        @Override
        public byte[] read(long nanos) throws IOException {
            if (selector.select(Math.max(1, nanos / 1_000_000)) == 0) {
                return null;
            }
            selector.selectedKeys().clear();
            receive.clear();
            try {
                if (channel.read(receive) < RadiusPacket.HEADER_LENGTH) {
                    return null;
                }
            } catch (PortUnreachableException e) {
                return null; // nobody listens yet: wait for the timeout and send again
            }
            return Arrays.copyOf(receive.array(), receive.position());
        }

        @Override
        public void retry() {}

        @Override
        public void close() throws IOException {
            selector.close();
            channel.close();
        }
    }

    /** One connection, plain TCP or TLS, made on the first request and again after one that got no answer. */
    private static final class Stream implements Link {
        private final InetSocketAddress server;
        private final javax.net.ssl.SSLContext tls; // null: plain TCP
        private java.net.Socket socket;
        private java.io.DataInputStream in;
        /** The last write found the connection closed: the next read says so. */
        private boolean gone;

        Stream(InetSocketAddress server, javax.net.ssl.SSLContext tls) {
            this.server = server;
            this.tls = tls;
        }

        @Override
        public void write(byte[] request) throws IOException {
            if (socket == null) {
                connect();
            }
            try {
                socket.getOutputStream().write(request);
                socket.getOutputStream().flush();
            } catch (javax.net.ssl.SSLException e) {
                throw refused(e);
            } catch (IOException e) { // closed by the server: a refusal if it left an alert, else no answer
                if (tls != null) {
                    try {
                        socket.setSoTimeout(250);
                        in.read();
                    } catch (javax.net.ssl.SSLException alert) {
                        throw refused(alert);
                    } catch (IOException ignored) {
                        // no alert to read: closed
                    }
                }
                retry();
                gone = true;
            }
        }

        /**
         * A TLS alert after connecting: with TLS 1.3 the server checks the client's certificate after the client has
         * finished, so a refused certificate shows on the first read or write, not in the handshake.
         */
        private UncheckedIOException refused(javax.net.ssl.SSLException e) {
            try {
                retry();
            } catch (IOException ignored) {
                // refused anyway
            }
            return new UncheckedIOException(
                    "cannot connect to " + server + " over RadSec: the server refused the TLS connection", e);
        }

        private void connect() {
            java.net.Socket plain = new java.net.Socket();
            try {
                plain.connect(server, 5_000);
                plain.setTcpNoDelay(true);
                java.net.Socket s = plain;
                if (tls != null) {
                    javax.net.ssl.SSLSocket secure = (javax.net.ssl.SSLSocket)
                            tls.getSocketFactory().createSocket(plain, server.getHostString(), server.getPort(), true);
                    secure.setUseClientMode(true);
                    secure.setSoTimeout(5_000);
                    secure.startHandshake(); // a refused certificate fails here with TLS 1.2
                    // with TLS 1.3 the server checks the client's certificate after the client has finished: wait a
                    // moment for its alert, so a refusal fails here too rather than on the first write or read
                    secure.setSoTimeout(250);
                    try {
                        java.io.PushbackInputStream probe = new java.io.PushbackInputStream(secure.getInputStream(), 1);
                        int first = probe.read();
                        if (first < 0) {
                            throw new java.io.EOFException("the server closed the connection after the handshake");
                        }
                        probe.unread(first);
                        socket = secure;
                        in = new java.io.DataInputStream(probe);
                        return;
                    } catch (java.net.SocketTimeoutException accepted) {
                        // nothing came: accepted
                    }
                    s = secure;
                }
                socket = s;
                in = new java.io.DataInputStream(s.getInputStream());
            } catch (IOException e) {
                try {
                    plain.close();
                } catch (IOException ignored) {
                    // failing anyway
                }
                throw new UncheckedIOException(
                        "cannot connect to " + server + (tls == null ? " over TCP" : " over RadSec")
                                + (e instanceof javax.net.ssl.SSLException
                                        ? ": the server refused the TLS connection"
                                        : ""),
                        e);
            }
        }

        @Override
        public byte[] read(long nanos) throws IOException {
            if (gone) {
                gone = false;
                return GONE;
            }
            socket.setSoTimeout((int) Math.max(1, nanos / 1_000_000));
            byte[] header = new byte[RadiusPacket.HEADER_LENGTH];
            try {
                in.readFully(header, 0, 4);
            } catch (java.net.SocketTimeoutException e) {
                return null;
            } catch (javax.net.ssl.SSLException e) {
                throw refused(e);
            } catch (java.io.EOFException | java.net.SocketException e) {
                retry();
                return GONE;
            }
            int length = ((header[2] & 0xFF) << 8) | (header[3] & 0xFF);
            if (length < RadiusPacket.HEADER_LENGTH || length > RadiusPacket.MAX_LENGTH) {
                retry(); // not RADIUS: the stream cannot be read further
                return GONE;
            }
            byte[] packet = Arrays.copyOf(header, length);
            try {
                in.readFully(packet, 4, length - 4);
            } catch (java.io.EOFException | java.net.SocketException e) {
                retry();
                return GONE;
            }
            return packet;
        }

        @Override
        public void retry() throws IOException {
            if (socket != null) {
                socket.close();
                socket = null;
                in = null;
            }
        }

        @Override
        public void close() throws IOException {
            retry();
        }
    }
}

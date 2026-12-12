/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.client;

import io.radiusward.eap.MsChap;
import io.radiusward.tacacs.codec.AcctReply;
import io.radiusward.tacacs.codec.Arguments;
import io.radiusward.tacacs.codec.AuthenReply;
import io.radiusward.tacacs.codec.AuthorResponse;
import io.radiusward.tacacs.codec.Obfuscation;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsEncoder;
import io.radiusward.tacacs.codec.TacacsPacket;
import io.radiusward.tacacs.codec.TacacsStatus;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * A TACACS+ client for development and tests, behaving as a network device (RFC 8907): logins with PAP, CHAP,
 * MS-CHAPv1, MS-CHAPv2 or the interactive ASCII exchange, {@code enable}, authorization and accounting requests, over
 * TLS 1.3 (RFC 9887) or plain TCP with a shared key.
 *
 * <pre>{@code
 * try (TacacsClient client = TacacsClient.plain("127.0.0.1", 49, "tac_plus_key")) {
 *     TacacsClient.Reply r = client.pap("alice", "secret");
 *     assert r.passed();
 * }
 * }</pre>
 *
 * <p>It asks for single-connection mode and keeps the connection while the server agrees; otherwise it connects again
 * for each session. Not thread-safe: one client per thread.
 */
public final class TacacsClient implements AutoCloseable {

    private static final int MAX_BODY = 1 << 20;

    /**
     * A server's answer: an authentication REPLY, authorization RESPONSE or accounting REPLY.
     *
     * @param type {@link Tacacs#TYPE_AUTHENTICATION}, {@link Tacacs#TYPE_AUTHORIZATION} or {@link Tacacs#TYPE_ACCOUNTING}
     * @param status the service's status, e.g. {@link Tacacs#AUTHEN_STATUS_PASS}
     * @param arguments an authorization RESPONSE's arguments, {@code name=value} or {@code name*value}
     */
    public record Reply(int type, int status, String serverMessage, List<String> arguments) {

        /** PASS, PASS_ADD or PASS_REPL, or SUCCESS: what the service grants. */
        public boolean passed() {
            return switch (type) {
                case Tacacs.TYPE_AUTHENTICATION -> status == Tacacs.AUTHEN_STATUS_PASS;
                case Tacacs.TYPE_AUTHORIZATION ->
                    status == Tacacs.AUTHOR_STATUS_PASS_ADD || status == Tacacs.AUTHOR_STATUS_PASS_REPL;
                default -> status == Tacacs.ACCT_STATUS_SUCCESS;
            };
        }
    }

    /** Opens a connection: plain TCP, or TLS 1.3 with a handshake. */
    private interface Connector {
        Socket connect() throws IOException;
    }

    private final Connector connector;
    private final byte[] key; // null over TLS
    private final SecureRandom random = new SecureRandom();
    private final TacacsEncoder encoder = new TacacsEncoder();
    private final Obfuscation obfuscation = new Obfuscation();
    private final UnsafeBuffer out = new UnsafeBuffer(new byte[70_000]);
    private Duration timeout = Duration.ofSeconds(5);
    private String port = "tty0";
    private String remoteAddress = "";
    private Socket socket;
    private DataInputStream in;
    private OutputStream output;
    private boolean single;

    private TacacsClient(Connector connector, byte[] key) {
        this.connector = connector;
        this.key = key;
    }

    /** Plain TACACS+ to {@code host:port}, its bodies obfuscated with {@code key}. */
    public static TacacsClient plain(String host, int port, String key) {
        return new TacacsClient(() -> new Socket(host, port), key.getBytes(StandardCharsets.UTF_8));
    }

    /** TACACS+ over TLS 1.3 to {@code host:port}; {@code context} holds the device's certificate and the server's CA. */
    public static TacacsClient tls(String host, int port, SSLContext context) {
        return new TacacsClient(
                () -> {
                    SSLSocket s = (SSLSocket) context.getSocketFactory().createSocket(host, port);
                    s.setEnabledProtocols(new String[] {"TLSv1.3"});
                    return s;
                },
                null);
    }

    /** How long to wait for each answer; 5 s by default. */
    public TacacsClient timeout(Duration timeout) {
        this.timeout = timeout;
        return this;
    }

    /** The port and remote address the requests name (a device's line and the user's address). */
    public TacacsClient line(String port, String remoteAddress) {
        this.port = port;
        this.remoteAddress = remoteAddress;
        return this;
    }

    // ---- authentication -----------------------------------------------------------------------------------------

    /** A PAP login. */
    public Reply pap(String user, String password) throws IOException {
        return start(Tacacs.AUTHEN_TYPE_PAP, Tacacs.AUTHEN_SVC_LOGIN, 1, user, ascii(password));
    }

    /** A CHAP login (RFC 1994) with a fresh challenge. */
    public Reply chap(String user, String password) throws IOException {
        byte[] challenge = bytes(16);
        int id = random.nextInt(256);
        MessageDigest md5 = md5();
        md5.update((byte) id);
        md5.update(ascii(password));
        md5.update(challenge);
        return start(
                Tacacs.AUTHEN_TYPE_CHAP,
                Tacacs.AUTHEN_SVC_PPP,
                1,
                user,
                concat(new byte[] {(byte) id}, challenge, md5.digest()));
    }

    /** An MS-CHAPv1 login (RFC 2433) with a fresh challenge: the NT response only. */
    public Reply msChap(String user, String password) throws IOException {
        byte[] challenge = bytes(8);
        byte[] nt = MsChap.challengeResponse(challenge, MsChap.ntHash(password));
        byte[] response = concat(new byte[24], nt, new byte[] {1}); // LM, NT, use the NT response
        return start(
                Tacacs.AUTHEN_TYPE_MSCHAP,
                Tacacs.AUTHEN_SVC_PPP,
                1,
                user,
                concat(new byte[] {(byte) random.nextInt(256)}, challenge, response));
    }

    /** An MS-CHAPv2 login (RFC 2759) with fresh challenges. */
    public Reply msChapV2(String user, String password) throws IOException {
        byte[] challenge = bytes(16);
        byte[] peer = bytes(16);
        byte[] nt = MsChap.ntResponse(challenge, peer, ascii(user), MsChap.ntHash(password));
        byte[] response = concat(peer, new byte[8], nt, new byte[] {0});
        return start(
                Tacacs.AUTHEN_TYPE_MSCHAPV2,
                Tacacs.AUTHEN_SVC_PPP,
                1,
                user,
                concat(new byte[] {(byte) random.nextInt(256)}, challenge, response));
    }

    /**
     * The interactive ASCII login a terminal does: the user name in the START (or when asked for it), the password
     * when asked for it.
     */
    public Reply login(String user, String password) throws IOException {
        return ascii(Tacacs.AUTHEN_SVC_LOGIN, 1, user, password, null);
    }

    /**
     * The interactive login of a user with a second factor: the user name and the password as {@link #login(String,
     * String)}, then {@code code} when the server asks for data (GETDATA), as a server asks for a one-time code after
     * the right password.
     */
    public Reply login(String user, String password, String code) throws IOException {
        return ascii(Tacacs.AUTHEN_SVC_LOGIN, 1, user, password, code);
    }

    /** {@code enable} to a privilege level, for the user logged in, with the level's password. */
    public Reply enable(String user, int level, String password) throws IOException {
        return ascii(Tacacs.AUTHEN_SVC_ENABLE, level, user, password, null);
    }

    /** @param code the answer to GETDATA; {@code null}: the password, as a terminal that knows only one secret */
    private Reply ascii(int service, int level, String user, String password, String code) throws IOException {
        int session = random.nextInt();
        encoder.header(Tacacs.MINOR_VERSION_DEFAULT, 1, flags(), session);
        int length = encoder.authenStart(
                out,
                0,
                Tacacs.AUTHEN_LOGIN,
                level,
                Tacacs.AUTHEN_TYPE_ASCII,
                service,
                ascii(user),
                ascii(port),
                ascii(remoteAddress),
                null);
        byte[] answer = exchange(length);
        for (int round = 0; round < 8; round++) { // a server asks for the user and the password at most
            Reply r = authen(answer);
            int asked = r.status();
            if (asked != Tacacs.AUTHEN_STATUS_GETUSER
                    && asked != Tacacs.AUTHEN_STATUS_GETPASS
                    && asked != Tacacs.AUTHEN_STATUS_GETDATA) {
                return finished(r);
            }
            int seq = (answer[2] & 0xFF) + 1;
            encoder.header(Tacacs.MINOR_VERSION_DEFAULT, seq, flags(), session);
            byte[] typed = ascii(
                    switch (asked) {
                        case Tacacs.AUTHEN_STATUS_GETUSER -> user;
                        case Tacacs.AUTHEN_STATUS_GETDATA -> code != null ? code : password;
                        default -> password;
                    });
            answer = exchange(encoder.authenContinue(out, 0, typed, null, false));
        }
        throw new IOException("TACACS+ server kept asking");
    }

    private Reply start(int type, int service, int level, String user, byte[] data) throws IOException {
        encoder.header(Tacacs.MINOR_VERSION_ONE, 1, flags(), random.nextInt());
        int length = encoder.authenStart(
                out,
                0,
                Tacacs.AUTHEN_LOGIN,
                level,
                type,
                service,
                ascii(user),
                ascii(port),
                ascii(remoteAddress),
                data);
        return finished(authen(exchange(length)));
    }

    private Reply authen(byte[] packet) throws IOException {
        TacacsPacket p = header(packet, Tacacs.TYPE_AUTHENTICATION);
        UnsafeBuffer b = new UnsafeBuffer(packet);
        AuthenReply r = new AuthenReply();
        if (r.wrap(b, p.bodyOffset(), p.bodyLength()) != TacacsStatus.OK) {
            throw new IOException("malformed TACACS+ REPLY");
        }
        return new Reply(
                Tacacs.TYPE_AUTHENTICATION,
                r.status(),
                b.getStringWithoutLengthAscii(r.serverMessageOffset(), r.serverMessageLength()),
                List.of());
    }

    // ---- authorization and accounting ---------------------------------------------------------------------------

    /** An authorization REQUEST for {@code user} with {@code args}, e.g. {@code service=shell}, {@code cmd=show}. */
    public Reply authorize(String user, String... args) throws IOException {
        encoder.header(Tacacs.MINOR_VERSION_DEFAULT, 1, flags(), random.nextInt());
        int length = encoder.authorRequest(
                out,
                0,
                Tacacs.AUTHEN_METH_TACACSPLUS,
                1,
                Tacacs.AUTHEN_TYPE_ASCII,
                Tacacs.AUTHEN_SVC_LOGIN,
                ascii(user),
                ascii(port),
                ascii(remoteAddress),
                ascii(args),
                args.length);
        byte[] packet = exchange(length);
        TacacsPacket p = header(packet, Tacacs.TYPE_AUTHORIZATION);
        UnsafeBuffer b = new UnsafeBuffer(packet);
        AuthorResponse r = new AuthorResponse();
        if (r.wrap(b, p.bodyOffset(), p.bodyLength()) != TacacsStatus.OK) {
            throw new IOException("malformed TACACS+ RESPONSE");
        }
        Arguments a = r.arguments();
        List<String> arguments = new ArrayList<>();
        for (int i = 0; i < a.count(); i++) {
            arguments.add(b.getStringWithoutLengthAscii(a.offset(i), a.length(i)));
        }
        return finished(new Reply(
                Tacacs.TYPE_AUTHORIZATION,
                r.status(),
                b.getStringWithoutLengthAscii(r.serverMessageOffset(), r.serverMessageLength()),
                List.copyOf(arguments)));
    }

    /**
     * An accounting REQUEST for {@code user} with {@code args}, e.g. {@code task_id=7}, {@code service=shell}.
     *
     * @param flags {@link Tacacs#ACCT_FLAG_START}, {@link Tacacs#ACCT_FLAG_STOP} or {@link Tacacs#ACCT_FLAG_WATCHDOG}
     */
    public Reply account(int flags, String user, String... args) throws IOException {
        encoder.header(Tacacs.MINOR_VERSION_DEFAULT, 1, flags(), random.nextInt());
        int length = encoder.acctRequest(
                out,
                0,
                flags,
                Tacacs.AUTHEN_METH_TACACSPLUS,
                1,
                Tacacs.AUTHEN_TYPE_ASCII,
                Tacacs.AUTHEN_SVC_LOGIN,
                ascii(user),
                ascii(port),
                ascii(remoteAddress),
                ascii(args),
                args.length);
        byte[] packet = exchange(length);
        TacacsPacket p = header(packet, Tacacs.TYPE_ACCOUNTING);
        UnsafeBuffer b = new UnsafeBuffer(packet);
        AcctReply r = new AcctReply();
        if (r.wrap(b, p.bodyOffset(), p.bodyLength()) != TacacsStatus.OK) {
            throw new IOException("malformed TACACS+ accounting REPLY");
        }
        return finished(new Reply(
                Tacacs.TYPE_ACCOUNTING,
                r.status(),
                b.getStringWithoutLengthAscii(r.serverMessageOffset(), r.serverMessageLength()),
                List.of()));
    }

    // ---- the connection -----------------------------------------------------------------------------------------

    private int flags() {
        return (key == null ? Tacacs.FLAG_UNENCRYPTED : 0) | Tacacs.FLAG_SINGLE_CONNECT;
    }

    /** Sends the packet of {@code length} bytes in {@link #out} and returns the answer, revealed. */
    private byte[] exchange(int length) throws IOException {
        if (length < 0) {
            throw new IllegalArgumentException("a field too long for TACACS+");
        }
        if (socket == null || socket.isClosed()) {
            socket = connector.connect();
            socket.setSoTimeout((int) timeout.toMillis());
            in = new DataInputStream(socket.getInputStream());
            output = socket.getOutputStream();
        }
        byte[] packet = new byte[length];
        out.getBytes(0, packet);
        if (key != null) {
            pad(packet);
        }
        output.write(packet);
        output.flush();
        byte[] head = new byte[Tacacs.HEADER_LENGTH];
        try {
            in.readFully(head);
        } catch (EOFException e) {
            drop();
            throw new IOException("TACACS+ server closed the connection");
        }
        int body = new UnsafeBuffer(head).getInt(8, ByteOrder.BIG_ENDIAN);
        if (body < 0 || body > MAX_BODY) {
            drop();
            throw new IOException("TACACS+ reply too long");
        }
        byte[] answer = Arrays.copyOf(head, Tacacs.HEADER_LENGTH + body);
        in.readFully(answer, Tacacs.HEADER_LENGTH, body);
        if (key != null && (answer[3] & Tacacs.FLAG_UNENCRYPTED) == 0) {
            pad(answer);
        }
        single = (answer[3] & Tacacs.FLAG_SINGLE_CONNECT) != 0;
        return answer;
    }

    /** A session is over: without single-connection mode the server closes the connection, and so does the client. */
    private Reply finished(Reply r) throws IOException {
        if (!single) {
            drop();
        }
        return r;
    }

    private TacacsPacket header(byte[] packet, int type) throws IOException {
        TacacsPacket p = new TacacsPacket();
        if (p.wrapReply(new UnsafeBuffer(packet), 0, packet.length, MAX_BODY) != TacacsStatus.OK || p.type() != type) {
            drop();
            throw new IOException("unexpected TACACS+ answer");
        }
        return p;
    }

    private void pad(byte[] packet) {
        obfuscation.apply(new UnsafeBuffer(packet), 0, packet.length, key);
    }

    private void drop() throws IOException {
        if (socket != null) {
            socket.close();
            socket = null;
        }
    }

    @Override
    public void close() throws IOException {
        drop();
    }

    private byte[] bytes(int n) {
        byte[] b = new byte[n];
        random.nextBytes(b);
        return b;
    }

    private static byte[] ascii(String s) {
        return s == null ? null : s.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[][] ascii(String... values) {
        return Arrays.stream(values).map(TacacsClient::ascii).toArray(byte[][]::new);
    }

    @SuppressWarnings("java:S4790") // MD5 is what CHAP is defined with (RFC 1994), not a choice of hash
    private static MessageDigest md5() {
        try {
            return MessageDigest.getInstance("MD5");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("MD5 is a required JDK algorithm", e);
        }
    }

    private static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) {
            n += p.length;
        }
        byte[] all = new byte[n];
        int at = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, all, at, p.length);
            at += p.length;
        }
        return all;
    }
}

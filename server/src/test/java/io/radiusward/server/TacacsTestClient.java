/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.tacacs.codec.Obfuscation;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsEncoder;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * A TACACS+ device for the agent's tests: over TLS 1.3 (RFC 9887) or plain TCP with a key (RFC 8907), packets written
 * with the codec's encoder and, over plain TCP, obfuscated on the way out and revealed on the way in.
 */
final class TacacsTestClient implements AutoCloseable {

    private final Socket socket;
    private final DataInputStream in;
    private final OutputStream out;
    private final byte[] key; // null over TLS
    private final Obfuscation obfuscation = new Obfuscation();

    private TacacsTestClient(Socket socket, byte[] key) throws IOException {
        this.socket = socket;
        this.key = key;
        socket.setSoTimeout(5_000);
        in = new DataInputStream(socket.getInputStream());
        out = socket.getOutputStream();
    }

    static TacacsTestClient tls(int port, SSLContext context) throws IOException {
        SSLSocket socket = (SSLSocket) context.getSocketFactory().createSocket("127.0.0.1", port);
        socket.setEnabledProtocols(new String[] {"TLSv1.3"});
        socket.setSoTimeout(5_000);
        socket.startHandshake();
        return new TacacsTestClient(socket, null);
    }

    static TacacsTestClient plain(int port, String key) throws IOException {
        return new TacacsTestClient(new Socket("127.0.0.1", port), key.getBytes(StandardCharsets.UTF_8));
    }

    /** The flags every packet of this client carries: UNENCRYPTED over TLS, none over plain TCP. */
    int transportFlags() {
        return key == null ? Tacacs.FLAG_UNENCRYPTED : 0;
    }

    /** An authentication START with PAP (minor version 1) for {@code user}, sequence 1. */
    byte[] authenStart(int session, int flags, String user) {
        return build(
                new TacacsEncoder().header(Tacacs.MINOR_VERSION_ONE, 1, transportFlags() | flags, session),
                (e, b) -> e.authenStart(
                        b,
                        0,
                        Tacacs.AUTHEN_LOGIN,
                        1,
                        Tacacs.AUTHEN_TYPE_PAP,
                        Tacacs.AUTHEN_SVC_LOGIN,
                        ascii(user),
                        ascii("tty0"),
                        ascii("192.0.2.9"),
                        ascii("password")));
    }

    /** Any authentication START, sequence 1. */
    byte[] authenStart(
            int session,
            int flags,
            int minor,
            int action,
            int privilege,
            int type,
            int service,
            String user,
            byte[] data) {
        return build(
                new TacacsEncoder().header(minor, 1, transportFlags() | flags, session),
                (e, b) -> e.authenStart(
                        b, 0, action, privilege, type, service, ascii(user), ascii("tty0"), ascii("192.0.2.9"), data));
    }

    /** An authentication CONTINUE with what the user typed, or an abort. */
    byte[] authenContinue(int session, int flags, int minor, int seq, String message, boolean abort) {
        return build(
                new TacacsEncoder().header(minor, seq, transportFlags() | flags, session),
                (e, b) -> e.authenContinue(b, 0, ascii(message), null, abort));
    }

    /** An authorization REQUEST with {@code args}, sequence 1. */
    byte[] authorRequest(int session, int flags, String... args) {
        return build(
                new TacacsEncoder().header(0, 1, transportFlags() | flags, session),
                (e, b) -> e.authorRequest(
                        b,
                        0,
                        Tacacs.AUTHEN_METH_TACACSPLUS,
                        15,
                        Tacacs.AUTHEN_TYPE_ASCII,
                        Tacacs.AUTHEN_SVC_LOGIN,
                        ascii("alice"),
                        ascii("tty0"),
                        ascii("192.0.2.9"),
                        ascii(args),
                        args.length));
    }

    /** An accounting START with {@code args}, sequence 1. */
    byte[] acctRequest(int session, int flags, String... args) {
        return build(
                new TacacsEncoder().header(0, 1, transportFlags() | flags, session),
                (e, b) -> e.acctRequest(
                        b,
                        0,
                        Tacacs.ACCT_FLAG_START,
                        Tacacs.AUTHEN_METH_TACACSPLUS,
                        1,
                        Tacacs.AUTHEN_TYPE_ASCII,
                        Tacacs.AUTHEN_SVC_LOGIN,
                        ascii("alice"),
                        ascii("tty0"),
                        ascii("192.0.2.9"),
                        ascii(args),
                        args.length));
    }

    private interface Body {
        int write(TacacsEncoder encoder, UnsafeBuffer buffer);
    }

    private static byte[] build(TacacsEncoder encoder, Body body) {
        UnsafeBuffer b = new UnsafeBuffer(new byte[70_000]);
        int length = body.write(encoder, b);
        byte[] packet = new byte[length];
        b.getBytes(0, packet);
        return packet;
    }

    static byte[] ascii(String s) {
        return s.getBytes(StandardCharsets.US_ASCII);
    }

    static byte[][] ascii(String... values) {
        return Arrays.stream(values).map(TacacsTestClient::ascii).toArray(byte[][]::new);
    }

    /** Sends a packet as the transport wants it: obfuscated with the key over plain TCP unless flagged UNENCRYPTED. */
    void send(byte[] packet) throws IOException {
        sendRaw(hidden(packet));
    }

    /** {@code packet} obfuscated with this client's key, if it is plain and not flagged UNENCRYPTED. */
    byte[] hidden(byte[] packet) {
        byte[] copy = packet.clone();
        if (key != null && (copy[3] & Tacacs.FLAG_UNENCRYPTED) == 0) {
            reveal(copy, key);
        }
        return copy;
    }

    /** Sends bytes as they are. */
    void sendRaw(byte[] bytes) throws IOException {
        out.write(bytes);
        out.flush();
    }

    /** The next packet, revealed over plain TCP; {@code null} when the server closed the connection. */
    byte[] receive() throws IOException {
        byte[] header = new byte[Tacacs.HEADER_LENGTH];
        try {
            in.readFully(header);
        } catch (EOFException e) {
            return null;
        }
        int length = new UnsafeBuffer(header).getInt(8, ByteOrder.BIG_ENDIAN);
        byte[] packet = Arrays.copyOf(header, Tacacs.HEADER_LENGTH + length);
        in.readFully(packet, Tacacs.HEADER_LENGTH, length);
        if (key != null && (packet[3] & Tacacs.FLAG_UNENCRYPTED) == 0) {
            reveal(packet, key);
        }
        return packet;
    }

    /** Applies the pad of the packet's own header to its body, in place: hides or reveals it. */
    private void reveal(byte[] packet, byte[] key) {
        UnsafeBuffer b = new UnsafeBuffer(packet);
        obfuscation.apply(
                b,
                Tacacs.HEADER_LENGTH,
                packet.length - Tacacs.HEADER_LENGTH,
                b.getInt(4, ByteOrder.BIG_ENDIAN),
                packet[0] & 0xFF,
                packet[2] & 0xFF,
                key);
    }

    /** Whether the server closed the connection within the socket timeout (nothing else arriving first). */
    boolean closedByServer() throws IOException {
        try {
            return in.read() < 0;
        } catch (SocketTimeoutException e) {
            return false;
        } catch (IOException e) {
            return true; // reset
        }
    }

    @Override
    public void close() throws IOException {
        socket.close();
    }
}

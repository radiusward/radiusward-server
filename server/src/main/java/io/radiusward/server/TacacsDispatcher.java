/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.tacacs.codec.AuthorRequest;
import io.radiusward.tacacs.codec.Obfuscation;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsEncoder;
import io.radiusward.tacacs.codec.TacacsPacket;
import io.radiusward.tacacs.codec.TacacsStatus;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * What a TACACS+ packet is and where it goes (RFC 8907, ADR 0070), on the {@link TacacsAgent}'s thread: a whole packet
 * of a connection bound to its device has its header checked (version, type, sequence number, length), the
 * obfuscation flag checked against the transport and its body revealed with the device's key; single-connection mode
 * agreed; then it goes to its session or starts one with its service: {@link TacacsLogins} (authentication, §5),
 * authorization (§6, decided by the {@link TacacsAuthorizer}s) or {@link TacacsAccounting} (§7). A packet that reaches
 * no service is answered with that service's ERROR. The answers of the workers and the cluster come back here, to the
 * session that still waits for them, and session timeouts end here. Never allocates per packet.
 */
final class TacacsDispatcher {

    private static final byte[] NO_AUTHENTICATION =
            "TACACS+ authentication is not available".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_ANSWER = "no answer from the identity stores".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_AUTHORIZATION =
            "TACACS+ authorization is not available".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_COMMIT = "no answer from the cluster".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_ACCOUNTING =
            "TACACS+ accounting is not available".getBytes(StandardCharsets.US_ASCII);

    private final TacacsAgent agent;
    private final TacacsConfig config;
    private final PeerSlots<TacacsConnection> connections;

    /** The packet being handled: wrapped by {@link #packet}, read by the services. */
    private final TacacsPacket header = new TacacsPacket();

    private final TacacsLogins logins;
    private final TacacsAuthorizations authorizations; // null: no rules file, authorization answered with ERROR
    private final TacacsAccounting accounting;
    private final AuthorRequest author = new AuthorRequest();
    private final Obfuscation obfuscation = new Obfuscation();
    private final TacacsEncoder encoder = new TacacsEncoder();
    private final ByteBuffer reply = ByteBuffer.allocate(TacacsAgent.REPLY_CAPACITY);
    private final UnsafeBuffer replyView = new UnsafeBuffer(reply);
    /**
     * Answers from the workers for a session or connection that has gone (answered by a timeout, or closed); not by
     * transport, since the connection whose slot a route names may be gone or another one now.
     */
    private final java.util.concurrent.atomic.AtomicLong staleReplies = new java.util.concurrent.atomic.AtomicLong();

    /**
     * @param link to the auth agent, whose workers decide logins; {@code null} without authentication
     * @param authorizations to the workers that decide authorization requests; {@code null} without rules
     * @param cluster to the cluster, which commits accounting records; {@code null}: accounting answered with ERROR
     * @param deviceIds the NAS id of each device, by its index, for the accounting commands
     */
    TacacsDispatcher(
            TacacsAgent agent,
            TacacsConfig config,
            PeerSlots<TacacsConnection> connections,
            TacacsLink link,
            TacacsAuthorizations authorizations,
            TacacsClusterLink cluster,
            int serverId,
            UnsafeBuffer[] virtualServerNames) {
        this.agent = agent;
        this.config = config;
        this.connections = connections;
        this.authorizations = authorizations;
        this.logins = new TacacsLogins(this, header, link);
        this.accounting =
                new TacacsAccounting(this, header, cluster, config.accountingPending(), serverId, virtualServerNames);
    }

    /** The answers of the workers (logins, authorization) and the cluster (accounting); the work done. */
    int read() {
        int work = logins.read();
        if (authorizations != null) {
            work += decided();
        }
        return work + accounting.read();
    }

    /** The agent's clock, read once per pass; the services time their sessions by it. */
    /**
     * The plain key of a connection's device, as reloaded; a device a reload removed or changed has its connection
     * closed (S4b), and until then its packets cannot be read.
     */
    private byte[] key(TacacsConnection c) throws IOException {
        TacacsConfig.Device d = agent.devices().device(c.device);
        if (d == null || d.key() == null) {
            throw new IOException("its device no longer has a key: removed or changed by a reload");
        }
        return d.key();
    }

    /** Device {@code index}'s name, as reloaded; {@code null} for one removed. */
    String deviceName(int index) {
        return agent.devices().name(index);
    }

    /** Device {@code index}'s NAS entry id, as reloaded. */
    int nasId(int index) {
        return agent.devices().nasId(index);
    }

    /** The virtual servers' names after a reload (S4b): a new one's records name it. */
    void virtualServerNames(UnsafeBuffer[] names) {
        accounting.virtualServerNames(names);
    }

    long now() {
        return agent.now();
    }

    /** Closes a connection whose session is over, once its last reply is written. */
    void closeIfDone(TacacsConnection c) {
        agent.closeIfDone(c);
    }

    /** A connection broke: closed. */
    void failed(TacacsConnection c, IOException e) {
        agent.failed(c, e);
    }

    /** A connection closed: a late commit for it finds it gone. */
    void forget(TacacsConnection c) {
        accounting.forget(c);
    }

    long staleReplies() {
        return staleReplies.get();
    }

    /** The accounting commands waiting for their commit; {@code null} without a cluster. */
    TacacsAccountingPending pending() {
        return accounting.pending();
    }

    /** The workers' authorization requests and slots; {@code null} without rules. */
    TacacsAuthorizations authorizations() {
        return authorizations;
    }

    /**
     * One whole packet of a connection bound to its device: its header checked, its body revealed, and the packet
     * handed to its session or, when it starts one, to its service.
     */
    void packet(TacacsConnection c, UnsafeBuffer buffer, int offset, int length) throws IOException {
        TacacsStatus status = header.wrapRequest(buffer, offset, length, config.maxBody());
        if (status != TacacsStatus.OK) {
            c.counters.increment(
                    status == TacacsStatus.TOO_LONG ? TacacsAgent.Counter.TOO_LONG : TacacsAgent.Counter.MALFORMED);
            throw new IOException("TACACS+ header: " + status);
        }
        if (header.unencrypted() != c.tls()) { // RFC 9887 §3.4: in clear over TLS; RFC 8907 §4.5: never in clear
            c.counters.increment(TacacsAgent.Counter.OBFUSCATION_MISMATCH);
            throw new IOException(c.tls() ? "obfuscated TACACS+ over TLS" : "unobfuscated plain TACACS+");
        }
        if (!c.tls()) {
            obfuscation.apply(header, buffer, key(c));
        }
        if (c.single == TacacsConnection.SINGLE_UNKNOWN) {
            c.single = config.singleConnect() && header.singleConnect()
                    ? TacacsConnection.SINGLE_YES
                    : TacacsConnection.SINGLE_NO;
            if (c.single == TacacsConnection.SINGLE_YES) {
                c.counters.increment(TacacsAgent.Counter.SINGLE_CONNECT);
            }
        }
        int type = header.type();
        c.counters.increment(
                switch (type) {
                    case Tacacs.TYPE_AUTHENTICATION -> TacacsAgent.Counter.AUTHENTICATION;
                    case Tacacs.TYPE_AUTHORIZATION -> TacacsAgent.Counter.AUTHORIZATION;
                    default -> TacacsAgent.Counter.ACCOUNTING;
                });
        int seq = header.sequenceNumber();
        int session = c.sessions.find(header.sessionId());
        if (seq == 255) { // RFC 8907 §4.1: never wraps; the session ends, unanswered
            c.counters.increment(TacacsAgent.Counter.BAD_SEQUENCE);
            if (session >= 0) {
                end(c, session);
            }
            return;
        }
        if (session >= 0) {
            logins.proceed(c, buffer, session, type, seq);
            return;
        }
        if (seq != 1) { // a session that never started, or has ended
            c.counters.increment(TacacsAgent.Counter.BAD_SEQUENCE);
            error(c, type);
            return;
        }
        if (c.single != TacacsConnection.SINGLE_YES && c.sessions.open() > 0) {
            c.counters.increment(TacacsAgent.Counter.BAD_SEQUENCE);
            throw new IOException("a second TACACS+ session without single-connection mode");
        }
        switch (type) {
            case Tacacs.TYPE_AUTHENTICATION -> logins.start(c, buffer);
            case Tacacs.TYPE_AUTHORIZATION -> authorize(c, buffer, offset, length);
            default -> accounting.account(c, buffer);
        }
    }

    // ---- authorization (RFC 8907 §6) ----------------------------------------------------------------------------

    /**
     * An authorization REQUEST, the first packet of its session: its body checked, then to the workers as it arrived;
     * answered when they have decided ({@link #decided}).
     *
     * @throws IOException on a malformed body, which closes the connection
     */
    private void authorize(TacacsConnection c, UnsafeBuffer buffer, int offset, int length) throws IOException {
        TacacsStatus body = author.wrap(buffer, header.bodyOffset(), header.bodyLength());
        if (body != TacacsStatus.OK) {
            c.counters.increment(TacacsAgent.Counter.MALFORMED);
            throw new IOException("TACACS+ body: " + body);
        }
        if (authorizations == null) {
            error(c, Tacacs.TYPE_AUTHORIZATION); // no rules on this RADIUS server
            return;
        }
        int s = c.sessions.start(
                header.sessionId(),
                Tacacs.TYPE_AUTHORIZATION,
                header.minorVersion(),
                author.privilegeLevel(),
                false,
                agent.now());
        if (s < 0) {
            c.counters.increment(TacacsAgent.Counter.SESSIONS_REFUSED);
            error(c, Tacacs.TYPE_AUTHORIZATION);
            return;
        }
        int slot = length <= authorizations.requestSize ? authorizations.allocate() : -1;
        if (slot >= 0) {
            authorizations.requests.putBytes(authorizations.requestOffset(slot), buffer, offset, length);
            authorizations.requestLength[slot] = length;
            authorizations.route[slot] = TacacsLink.route(c.index, c.generation, s, c.sessions.generation(s));
            authorizations.device[slot] = c.device;
            authorizations.flags[slot] = flags(c);
            if (!authorizations.work.offer(authorizations.ids[slot])) {
                authorizations.release(slot);
                slot = -1;
            }
        }
        if (slot < 0) {
            c.counters.increment(TacacsAgent.Counter.AUTH_BUSY);
            end(c, s);
            error(c, Tacacs.TYPE_AUTHORIZATION);
            return;
        }
        c.sessions.waitFor(s, TacacsSessions.IN_FLIGHT, header.sequenceNumber(), agent.now());
    }

    /** The workers' decisions, sent to the sessions that still wait for them. */
    private int decided() {
        int work = 0;
        for (Integer id = authorizations.done.poll(); id != null; id = authorizations.done.poll()) {
            work++;
            int slot = id;
            long route = authorizations.route[slot];
            TacacsConnection c = waiting(route);
            int length = authorizations.replyLength[slot];
            if (c != null) {
                UnsafeBuffer view = authorizations.replyViews[slot];
                int status = view.getByte(Tacacs.HEADER_LENGTH) & 0xFF;
                c.counters.increment(
                        status == Tacacs.AUTHOR_STATUS_PASS_ADD
                                ? TacacsAgent.Counter.AUTHORIZED
                                : status == Tacacs.AUTHOR_STATUS_FAIL
                                        ? TacacsAgent.Counter.DENIED
                                        : TacacsAgent.Counter.AUTHORIZATION_ERRORS);
                try {
                    send(c, view, authorizations.replies[slot], length);
                    end(c, TacacsLink.session(route));
                    c.flush();
                    agent.closeIfDone(c);
                } catch (IOException e) {
                    agent.failed(c, e);
                }
            }
            authorizations.release(slot);
        }
        return work;
    }

    // ---- sessions and replies, for the services -----------------------------------------------------------------

    /** The session's last answer, an ERROR of its own service, which ends it. */
    void sessionError(TacacsConnection c, int s, int seq, byte[] message) throws IOException {
        int type = c.sessions.type(s);
        if (type == Tacacs.TYPE_AUTHENTICATION) {
            logins.finish(c, s, seq, Tacacs.AUTHEN_STATUS_ERROR, message);
            return;
        }
        encoder.header(c.sessions.minorVersion(s), seq, flags(c), c.sessions.id(s));
        send(
                c,
                type == Tacacs.TYPE_AUTHORIZATION
                        ? encoder.authorResponse(replyView, 0, Tacacs.AUTHOR_STATUS_ERROR, null, 0, message, null)
                        : encoder.acctReply(replyView, 0, Tacacs.ACCT_STATUS_ERROR, message, null),
                seq);
        end(c, s);
    }

    /** Answers the packet {@link #header} holds with its service's ERROR status, which ends the session. */
    void error(TacacsConnection c, int type) throws IOException {
        error(c, type, NO_AUTHENTICATION);
    }

    /** ERROR; {@code authenticationMessage} is the server message of an authentication REPLY. */
    void error(TacacsConnection c, int type, byte[] authenticationMessage) throws IOException {
        int seq = header.sequenceNumber() + 1;
        encoder.header(header.minorVersion(), seq, flags(c), header.sessionId());
        int length = switch (type) {
            case Tacacs.TYPE_AUTHENTICATION ->
                encoder.authenReply(replyView, 0, Tacacs.AUTHEN_STATUS_ERROR, 0, authenticationMessage, null);
            case Tacacs.TYPE_AUTHORIZATION ->
                encoder.authorResponse(replyView, 0, Tacacs.AUTHOR_STATUS_ERROR, null, 0, NO_AUTHORIZATION, null);
            default -> encoder.acctReply(replyView, 0, Tacacs.ACCT_STATUS_ERROR, NO_ACCOUNTING, null);
        };
        send(c, length, seq);
        if (c.sessions.open() == 0) {
            closeUnlessSingle(c);
        }
    }

    /** Ends a session; without single-connection mode its connection closes once the last reply is written. */
    void end(TacacsConnection c, int s) {
        accounting.forget(c, s); // a late commit finds the session gone: stale
        c.sessions.end(s);
        if (c.sessions.open() == 0) {
            closeUnlessSingle(c);
        }
    }

    static void closeUnlessSingle(TacacsConnection c) {
        if (c.single != TacacsConnection.SINGLE_YES) {
            c.closing = true; // RFC 8907 §4.3: one session per connection, closed after it
        }
    }

    /** The flags of a reply on this connection: UNENCRYPTED over TLS, SINGLE_CONNECT once agreed. */
    static int flags(TacacsConnection c) {
        return (c.tls() ? Tacacs.FLAG_UNENCRYPTED : 0)
                | (c.single == TacacsConnection.SINGLE_YES ? Tacacs.FLAG_SINGLE_CONNECT : 0);
    }

    /** Obfuscates a reply written to {@link #replyView} over plain TACACS+, and writes it to the connection. */
    private void send(TacacsConnection c, int length, int seq) throws IOException {
        send(c, replyView, reply, length);
    }

    /** A reply written in clear to {@code view} (over {@code bytes}): obfuscated by its own header, then sent. */
    void send(TacacsConnection c, UnsafeBuffer view, ByteBuffer bytes, int length) throws IOException {
        if (!c.tls()) {
            obfuscation.apply(view, 0, length, key(c));
        }
        bytes.clear().limit(length);
        c.send(bytes);
        c.counters.increment(TacacsAgent.Counter.REPLIES);
    }

    /**
     * The connection whose session a route names, if that session still waits for the workers or the cluster;
     * otherwise {@code null}, counted as stale (answered by the timeout, or closed).
     */
    TacacsConnection waiting(long route) {
        TacacsConnection c = connections.get(TacacsLink.connection(route));
        int s = TacacsLink.session(route);
        if (c == null
                || c.generation != TacacsLink.connectionGeneration(route)
                || s >= c.sessions.capacity()
                || c.sessions.state(s) != TacacsSessions.IN_FLIGHT
                || c.sessions.generation(s) != TacacsLink.sessionGeneration(route)) {
            staleReplies.lazySet(staleReplies.get() + 1); // the agent thread only: the transport may be gone with it
            return null;
        }
        return c;
    }

    /** Logins the workers did not answer in time get ERROR; those whose user stopped typing end. */
    void expire(TacacsConnection c) {
        long auth = config.authTimeout().toNanos();
        long session = config.sessionTimeout().toNanos();
        try {
            for (int s = 0; s < c.sessions.capacity(); s++) {
                int state = c.sessions.state(s);
                long waited = agent.now() - c.sessions.since(s);
                if (state == TacacsSessions.IN_FLIGHT && waited > auth) {
                    c.counters.increment(TacacsAgent.Counter.AUTH_TIMEOUTS);
                    sessionError(
                            c,
                            s,
                            c.sessions.sequence(s) + 1,
                            c.sessions.type(s) == Tacacs.TYPE_ACCOUNTING ? NO_COMMIT : NO_ANSWER);
                } else if (state != TacacsSessions.FREE && state != TacacsSessions.IN_FLIGHT && waited > session) {
                    c.counters.increment(TacacsAgent.Counter.SESSION_TIMEOUTS);
                    end(c, s);
                }
            }
            c.flush();
            agent.closeIfDone(c);
        } catch (IOException e) {
            agent.failed(c, e);
        }
    }
}

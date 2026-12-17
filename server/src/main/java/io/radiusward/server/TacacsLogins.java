/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.radius.codec.DecodeStatus;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.codec.attributes.Ietf;
import io.radiusward.tacacs.codec.AuthenContinue;
import io.radiusward.tacacs.codec.AuthenStart;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsEncoder;
import io.radiusward.tacacs.codec.TacacsPacket;
import io.radiusward.tacacs.codec.TacacsStatus;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import org.agrona.concurrent.MessageHandler;
import org.agrona.concurrent.UnsafeBuffer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The authentication service of the {@link TacacsAgent} (RFC 8907 §5, ADR 0070). A START is checked and either
 * answered at once (an option not supported, the wrong header minor version, no authentication on this RADIUS
 * server), prompted for what an ASCII login lacks, or handed to the auth agent's workers as an Access-Request through
 * the {@link TacacsLink}, so that the identity stores, check items, reject delay and authentication log of RADIUS
 * decide it; the CONTINUEs of a prompted session bring the user name and the password; the workers' decision comes
 * back as the session's last REPLY. On the agent's thread, with its clock; allocates nothing per packet.
 */
final class TacacsLogins {

    private static final Logger LOG = LogManager.getLogger(TacacsLogins.class);

    private static final byte[] USERNAME = "Username: ".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PASSWORD = "Password: ".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NOT_SUPPORTED = "not supported".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_USER = "no user name".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] TOO_LONG = "user name or password too long".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BAD_DATA = "malformed CHAP or MS-CHAP data".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] BUSY = "authentication busy".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NO_SESSION = "too many sessions on this connection".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] NONE = new byte[0];

    /**
     * The FAIL of a single-round login (PAP, CHAP, MS-CHAP) whose user needs a one-time code (ADR 0053): it cannot be
     * asked for in that login, only in an interactive one or appended to the password.
     */
    private static final byte[] CODE_NEEDED =
            "this user needs a one-time code: log in interactively, or append the code to the password"
                    .getBytes(StandardCharsets.US_ASCII);

    /** The ERROR's message for a login with the wrong header minor version (RFC 8907 §5.4.2), shown by the device. */
    private static final byte[] MINOR_VERSION_ONE_NEEDED =
            "PAP, CHAP and MS-CHAP logins need TACACS+ minor version 1 (RFC 8907 section 5.4.2)"
                    .getBytes(StandardCharsets.US_ASCII);

    private static final byte[] MINOR_VERSION_DEFAULT_NEEDED =
            "ASCII logins need TACACS+ minor version 0 (RFC 8907 section 5.4.2)".getBytes(StandardCharsets.US_ASCII);

    private final TacacsDispatcher agent;
    /** The packet the agent is handling, wrapped by it. */
    private final TacacsPacket header;

    private final TacacsLink link; // null: authentication not enabled on this RADIUS server
    private final String[] names;
    private final TacacsVersionWarnings versionWarnings;
    private final AuthenStart start = new AuthenStart();
    private final AuthenContinue authenContinue = new AuthenContinue();
    private final TacacsAccessRequests accessRequests =
            new TacacsAccessRequests(new java.security.SecureRandom().nextLong());
    private final UnsafeBuffer request = new UnsafeBuffer(new byte[RadiusPacket.MAX_LENGTH]);
    private final RadiusPacket answer = new RadiusPacket();
    private final MessageHandler answers = this::onAnswer;
    private final TacacsEncoder encoder = new TacacsEncoder();
    private final ByteBuffer reply = ByteBuffer.allocate(TacacsAgent.REPLY_CAPACITY);
    private final UnsafeBuffer replyView = new UnsafeBuffer(reply);

    /**
     * @param header the agent's view of the packet it is handling
     * @param link to the auth agent, whose workers decide logins; {@code null} without authentication
     * @param names the devices' NAS entry names by index, for the log
     */
    TacacsLogins(TacacsDispatcher agent, TacacsPacket header, TacacsLink link, String[] names) {
        this.agent = agent;
        this.header = header;
        this.link = link;
        this.names = names;
        this.versionWarnings = new TacacsVersionWarnings(names.length);
    }

    /** The workers' decisions that arrived, each answered; how many. */
    int read() {
        return link == null ? 0 : link.fromAuth.read(answers, 64);
    }

    /**
     * An authentication START, the first packet of its session: its body checked, then the header minor version
     * against its type (RFC 8907 §5.4.2), then the login.
     *
     * @throws IOException on a malformed body, which closes the connection
     */
    void start(TacacsConnection c, UnsafeBuffer buffer) throws IOException {
        TacacsStatus body = start.wrap(buffer, header.bodyOffset(), header.bodyLength());
        if (body != TacacsStatus.OK) {
            c.counters.increment(TacacsAgent.Counter.MALFORMED);
            throw new IOException("TACACS+ body: " + body);
        }
        if (header.minorVersion() != start.expectedMinorVersion()) {
            c.counters.increment(TacacsAgent.Counter.BAD_VERSION); // PAP, CHAP and MS-CHAP use minor version 1
            wrongMinorVersion(c);
            agent.error(
                    c,
                    Tacacs.TYPE_AUTHENTICATION,
                    start.expectedMinorVersion() == Tacacs.MINOR_VERSION_ONE
                            ? MINOR_VERSION_ONE_NEEDED
                            : MINOR_VERSION_DEFAULT_NEEDED);
        } else if (link == null) {
            agent.error(c, Tacacs.TYPE_AUTHENTICATION); // no authentication on this RADIUS server
        } else {
            login(c, buffer);
        }
    }

    /**
     * Says in the log why a login was refused with ERROR for its header minor version, so whoever reads it after a
     * device's failed login finds the reason: every refusal at DEBUG, and a WARN per device at once and then at most
     * once a minute with the count since ({@link TacacsVersionWarnings}). Not per packet on the TACACS+ thread
     * otherwise: a device that keeps sending such logins cannot flood the log.
     */
    private void wrongMinorVersion(TacacsConnection c) {
        int got = header.minorVersion();
        int required = start.expectedMinorVersion();
        String login = loginName(start.authenticationType());
        if (LOG.isDebugEnabled()) {
            LOG.debug(
                    "TACACS+ {} login from device {} ({}) answered with ERROR: header minor version {}, RFC 8907"
                            + " section 5.4.2 requires {}",
                    login,
                    names[c.device],
                    c.remote,
                    got,
                    required);
        }
        int count = versionWarnings.refused(c.device, agent.now());
        if (count > 0) {
            LOG.warn(
                    "TACACS+ device {} ({}) sent a {} login with header minor version {}, but RFC 8907 section 5.4.2"
                            + " requires {} for it: answered with ERROR, so the user cannot log in this way. The"
                            + " device's TACACS+ client does not follow the RFC: update it, or have it use another"
                            + " login method (ASCII uses minor version 0). {} such login(s) since the last warning;"
                            + " at most one warning a minute per device, every one at DEBUG",
                    names[c.device],
                    c.remote,
                    login,
                    got,
                    required,
                    count);
        }
    }

    /** A login type by its RFC 8907 name, for the log. */
    static String loginName(int authenticationType) {
        return switch (authenticationType) {
            case Tacacs.AUTHEN_TYPE_ASCII -> "ASCII";
            case Tacacs.AUTHEN_TYPE_PAP -> "PAP";
            case Tacacs.AUTHEN_TYPE_CHAP -> "CHAP";
            case Tacacs.AUTHEN_TYPE_MSCHAP -> "MS-CHAP";
            case Tacacs.AUTHEN_TYPE_MSCHAPV2 -> "MS-CHAPv2";
            default -> "unknown type";
        };
    }

    /** The START of a login: PAP, CHAP and MS-CHAP go to the workers; an ASCII login asks for what it lacks. */
    private void login(TacacsConnection c, UnsafeBuffer buffer) throws IOException {
        int sessionId = header.sessionId();
        int minor = header.minorVersion();
        int type = start.authenticationType();
        boolean enable = start.authenticationService() == Tacacs.AUTHEN_SVC_ENABLE;
        byte[] enableUser = enable ? accessRequests.enableUser(start.privilegeLevel()) : null;
        if (start.action() != Tacacs.AUTHEN_LOGIN
                || !(type == Tacacs.AUTHEN_TYPE_ASCII
                        || type == Tacacs.AUTHEN_TYPE_PAP
                        || type == Tacacs.AUTHEN_TYPE_CHAP
                        || type == Tacacs.AUTHEN_TYPE_MSCHAP
                        || type == Tacacs.AUTHEN_TYPE_MSCHAPV2)
                || (enable && enableUser == null)) {
            c.counters.increment(TacacsAgent.Counter.NOT_SUPPORTED); // RFC 8907 §5.4.2: not implemented is a FAIL
            authen(c, sessionId, minor, 2, Tacacs.AUTHEN_STATUS_FAIL, 0, NOT_SUPPORTED);
            TacacsDispatcher.closeUnlessSingle(c);
            return;
        }
        int s = c.sessions.start(
                sessionId, Tacacs.TYPE_AUTHENTICATION, minor, start.privilegeLevel(), enable, agent.now());
        if (s < 0) {
            c.counters.increment(TacacsAgent.Counter.SESSIONS_REFUSED);
            authen(c, sessionId, minor, 2, Tacacs.AUTHEN_STATUS_ERROR, 0, NO_SESSION);
            return;
        }
        TacacsSessions table = c.sessions;
        table.loginType[s] = type;
        if (enable) { // the credential is the level's, whoever is logged in
            System.arraycopy(enableUser, 0, table.user[s], 0, enableUser.length);
            table.userLength[s] = enableUser.length;
        } else {
            table.userLength[s] = TacacsSessions.copy(buffer, start.userOffset(), start.userLength(), table.user[s]);
        }
        table.portLength[s] = TacacsSessions.copy(buffer, start.portOffset(), start.portLength(), table.port[s]);
        table.remoteLength[s] =
                TacacsSessions.copy(buffer, start.remoteAddressOffset(), start.remoteAddressLength(), table.remote[s]);
        if (type != Tacacs.AUTHEN_TYPE_ASCII) {
            submit(c, s, type, buffer, start.dataOffset(), start.dataLength(), 1);
        } else if (table.userLength[s] == 0) {
            prompt(c, s, TacacsSessions.AWAIT_USER, Tacacs.AUTHEN_STATUS_GETUSER, 0, USERNAME, 2);
        } else {
            prompt(
                    c,
                    s,
                    TacacsSessions.AWAIT_PASS,
                    Tacacs.AUTHEN_STATUS_GETPASS,
                    Tacacs.REPLY_FLAG_NOECHO,
                    PASSWORD,
                    2);
        }
    }

    /**
     * A packet of a session that has started, of any service: the CONTINUE an authentication session asked for, with
     * a user name, a password or a one-time code; anything else is out of sequence and ends the session with ERROR.
     *
     * @throws IOException on a malformed CONTINUE, which closes the connection
     */
    void proceed(TacacsConnection c, UnsafeBuffer buffer, int s, int type, int seq) throws IOException {
        TacacsSessions table = c.sessions;
        int state = table.state(s);
        if (type != table.type(s) || state == TacacsSessions.IN_FLIGHT || seq != table.sequence(s) + 1) {
            c.counters.increment(TacacsAgent.Counter.BAD_SEQUENCE);
            agent.sessionError(c, s, seq + 1, NONE);
            return;
        }
        if (authenContinue.wrap(buffer, header.bodyOffset(), header.bodyLength()) != TacacsStatus.OK) {
            c.counters.increment(TacacsAgent.Counter.MALFORMED);
            throw new IOException("TACACS+ CONTINUE malformed");
        }
        if (authenContinue.abort()) { // RFC 8907 §5.4.3: the device ends the session
            c.counters.increment(TacacsAgent.Counter.ABORTED);
            agent.end(c, s);
            return;
        }
        int at = authenContinue.userMessageOffset();
        int length = authenContinue.userMessageLength();
        if (state == TacacsSessions.AWAIT_USER) {
            if (length == 0 || length > 255) {
                c.counters.increment(TacacsAgent.Counter.FAILED);
                finish(c, s, seq + 1, Tacacs.AUTHEN_STATUS_FAIL, length == 0 ? NO_USER : TOO_LONG);
                return;
            }
            table.userLength[s] = TacacsSessions.copy(buffer, at, length, table.user[s]);
            prompt(
                    c,
                    s,
                    TacacsSessions.AWAIT_PASS,
                    Tacacs.AUTHEN_STATUS_GETPASS,
                    Tacacs.REPLY_FLAG_NOECHO,
                    PASSWORD,
                    seq + 1);
            return;
        }
        submit(c, s, Tacacs.AUTHEN_TYPE_ASCII, buffer, at, length, seq);
    }

    /** The login as an Access-Request to the workers; answered when their decision comes back ({@link #onAnswer}). */
    private void submit(TacacsConnection c, int s, int type, UnsafeBuffer data, int offset, int length, int seq)
            throws IOException {
        TacacsSessions table = c.sessions;
        NasClient nas = link.clients[c.device];
        if (nas == null) { // a device whose NAS entry has gone
            c.counters.increment(TacacsAgent.Counter.NAS_REFUSED);
            finish(c, s, seq + 1, Tacacs.AUTHEN_STATUS_ERROR, NONE);
            return;
        }
        int written = accessRequests.write(
                request,
                s,
                nas.secret(),
                table.enable(s),
                table.user[s],
                table.userLength[s],
                type,
                data,
                offset,
                length,
                table.port[s],
                table.portLength[s],
                table.remote[s],
                table.remoteLength[s],
                table.radiusState[s],
                table.state(s) == TacacsSessions.AWAIT_DATA ? table.radiusStateLength[s] : 0);
        if (written < 0) {
            c.counters.increment(TacacsAgent.Counter.FAILED);
            finish(
                    c,
                    s,
                    seq + 1,
                    Tacacs.AUTHEN_STATUS_FAIL,
                    written == TacacsAccessRequests.TOO_LONG
                            ? (table.userLength[s] == 0 ? NO_USER : TOO_LONG)
                            : BAD_DATA);
            return;
        }
        long route = TacacsLink.route(c.index, c.generation, s, table.generation(s));
        if (!RadsecLink.request(link.toAuth, route, c.device, request, 0, written)) {
            c.counters.increment(TacacsAgent.Counter.AUTH_BUSY);
            finish(c, s, seq + 1, Tacacs.AUTHEN_STATUS_ERROR, BUSY);
            return;
        }
        request.setMemory(0, written, (byte) 0); // the password is in it, encrypted or as CHAP data
        table.waitFor(s, TacacsSessions.IN_FLIGHT, seq, agent.now());
        c.counters.increment(TacacsAgent.Counter.LOGINS);
    }

    /**
     * The workers' decision on a login: Access-Accept is PASS, anything else FAIL, with its Reply-Message. An
     * Access-Challenge asks for a one-time code (ADR 0053): an interactive login gets GETDATA with the challenge's
     * Reply-Message as its prompt, and the CONTINUE that answers goes back to the workers with the challenge's State; a
     * single-round login cannot be asked and gets FAIL.
     */
    private void onAnswer(int msgTypeId, org.agrona.DirectBuffer buffer, int index, int length) {
        long route = buffer.getLong(index);
        TacacsConnection c = agent.waiting(route);
        if (c == null) {
            return;
        }
        int s = TacacsLink.session(route);
        int code = buffer.getByte(index + 8) & 0xFF;
        boolean accepted = code == RadiusCode.ACCESS_ACCEPT;
        int messageOffset = 0;
        int messageLength = 0;
        int stateAt = -1;
        if (answer.wrap(buffer, index + 8, length - 8) == DecodeStatus.OK) {
            int at = answer.findAttribute(Ietf.REPLY_MESSAGE);
            if (at >= 0) {
                messageOffset = answer.valueOffset(at);
                messageLength = answer.valueLength(at);
            }
            stateAt = code == RadiusCode.ACCESS_CHALLENGE ? answer.findAttribute(Ietf.STATE) : -1;
        }
        TacacsSessions table = c.sessions;
        try {
            int seq = table.sequence(s) + 1;
            encoder.header(table.minorVersion(s), seq, TacacsDispatcher.flags(c), table.id(s));
            if (stateAt >= 0 && table.loginType[s] == Tacacs.AUTHEN_TYPE_ASCII) {
                int stateLength = answer.valueLength(stateAt);
                buffer.getBytes(answer.valueOffset(stateAt), table.radiusState[s], 0, stateLength);
                table.radiusStateLength[s] = stateLength;
                c.counters.increment(TacacsAgent.Counter.PROMPTS);
                agent.send(
                        c,
                        replyView,
                        reply,
                        encoder.authenReply(
                                replyView,
                                0,
                                Tacacs.AUTHEN_STATUS_GETDATA,
                                Tacacs.REPLY_FLAG_NOECHO,
                                buffer,
                                messageOffset,
                                messageLength));
                table.waitFor(s, TacacsSessions.AWAIT_DATA, seq, agent.now());
                c.flush();
                return;
            }
            c.counters.increment(accepted ? TacacsAgent.Counter.PASSED : TacacsAgent.Counter.FAILED);
            int status = accepted ? Tacacs.AUTHEN_STATUS_PASS : Tacacs.AUTHEN_STATUS_FAIL;
            int written = code == RadiusCode.ACCESS_CHALLENGE
                    ? encoder.authenReply(replyView, 0, status, 0, CODE_NEEDED, null)
                    : encoder.authenReply(replyView, 0, status, 0, buffer, messageOffset, messageLength);
            agent.send(c, replyView, reply, written);
            agent.end(c, s);
            c.flush();
            agent.closeIfDone(c);
        } catch (IOException e) {
            agent.failed(c, e);
        }
    }

    /** A GETUSER or GETPASS prompt; the session waits for the CONTINUE with the answer. */
    private void prompt(TacacsConnection c, int s, int waitFor, int status, int replyFlags, byte[] text, int seq)
            throws IOException {
        c.counters.increment(TacacsAgent.Counter.PROMPTS);
        authen(c, c.sessions.id(s), c.sessions.minorVersion(s), seq, status, replyFlags, text);
        c.sessions.waitFor(s, waitFor, seq, agent.now());
    }

    /** The last REPLY of a session, which ends it. */
    void finish(TacacsConnection c, int s, int seq, int status, byte[] message) throws IOException {
        authen(c, c.sessions.id(s), c.sessions.minorVersion(s), seq, status, 0, message);
        agent.end(c, s);
    }

    private void authen(TacacsConnection c, int sessionId, int minor, int seq, int status, int replyFlags, byte[] text)
            throws IOException {
        encoder.header(minor, seq, TacacsDispatcher.flags(c), sessionId);
        agent.send(c, replyView, reply, encoder.authenReply(replyView, 0, status, replyFlags, text, null));
    }
}

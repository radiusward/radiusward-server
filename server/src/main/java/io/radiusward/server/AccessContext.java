/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.radius.codec.AccessRequests;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.codec.RadiusPacketEncoder;
import org.agrona.DirectBuffer;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * One Access-Request as a worker hands it to the {@link AccessHandler}: the validated request, its NAS entry,
 * credential helpers and the reply attributes being written. One instance per worker, reused for every request;
 * nothing in it outlives the call.
 */
public final class AccessContext {

    private final RadiusPacket request = new RadiusPacket();
    private final AccessRequests credentials = new AccessRequests();
    private final UnsafeBuffer replyBuffer = new UnsafeBuffer(new byte[RadiusPacket.MAX_LENGTH]);
    private final RadiusPacketEncoder reply = new RadiusPacketEncoder();
    private NasClient nas;
    private int virtualServer;
    private long userSalt;
    private Object handlerState;
    private SessionLimits sessionLimits = SessionLimits.NONE;

    AccessContext() {}

    private Tracer.Trace trace;
    private String reason;

    /** The login's method as the handler named it ({@code PAP}, {@code EAP-TLS}, …); a constant, {@code null}: unknown. */
    private String method;

    private boolean dry; // a test of a login (V5g): nothing leased or reserved

    /** Whether this request is a test of a login, decided without leasing an address or holding a place. */
    boolean dry() {
        return dry;
    }

    void dry(boolean dry) {
        this.dry = dry;
    }

    /** Why the request was rejected or not answered, as the handler recorded it (ADR 0058); {@code null}: unknown. */
    String reason() {
        return reason;
    }

    /** Records the first cause; later ones follow from it. */
    void reason(String reason) {
        if (this.reason == null) {
            this.reason = reason;
        }
    }

    String method() {
        return method;
    }

    /** Records the method: a constant string, so nothing is allocated per request (ADR 0058). */
    void method(String method) {
        this.method = method;
    }

    /** The user the stores found for this request, and its store and groups: what decided (ADR 0058, amended). */
    private UserDirectory.Found found;

    UserDirectory.Found found() {
        return found;
    }

    void found(UserDirectory.Found found) {
        this.found = found;
    }

    /** Whether a one-time code was accepted in this request (ADR 0058, amended). */
    private boolean oneTimeCode;

    boolean oneTimeCode() {
        return oneTimeCode;
    }

    void oneTimeCode(boolean given) {
        this.oneTimeCode = given;
    }

    /** The authentication log of the worker deciding this request; {@code null}: none. Not reset per request. */
    private AuthLog authLog;

    AuthLog authLog() {
        return authLog;
    }

    void authLog(AuthLog log) {
        this.authLog = log;
    }

    /** The trace of this request (ADR 0052), {@code null} when it is not traced. */
    Tracer.Trace trace() {
        return trace;
    }

    void trace(Tracer.Trace trace) {
        this.trace = trace;
    }

    void reset(DirectBuffer buffer, int offset, int length, NasClient nas) {
        trace = null;
        reason = null;
        method = null;
        found = null;
        oneTimeCode = false;
        dry = false;
        request.wrap(buffer, offset, length);
        this.nas = nas;
        reply.wrap(replyBuffer, 0).header(0, 0); // only the attributes after the header are used
    }

    /** The request, already validated: an Access-Request with a verified Message-Authenticator if it had one. */
    public RadiusPacket request() {
        return request;
    }

    /** The NAS entry the request came from (its secret, vendor, identity). */
    public NasClient nas() {
        return nas;
    }

    /** User-Password decryption, CHAP verification, method detection. */
    public AccessRequests credentials() {
        return credentials;
    }

    /**
     * Encoder for the reply attributes (Session-Timeout, Reply-Message, …); Message-Authenticator and Proxy-State
     * are added by the RADIUS server.
     */
    public RadiusPacketEncoder reply() {
        return reply;
    }

    /**
     * What the handler keeps for this worker (its caches), {@code null} until it sets it. A context is only ever used
     * by its own worker thread, so this state needs no locking (single writer, like the agents' own tables).
     */
    /** The index of the virtual server the request arrived on (ADR 0074); 0 for {@code default}. */
    public int virtualServer() {
        return virtualServer;
    }

    void virtualServer(int index) {
        this.virtualServer = index;
    }

    private String virtualServerName = VirtualServers.DEFAULT;

    /** The name of the virtual server the request arrived on: what its usage counters and first login look up. */
    public String virtualServerName() {
        return virtualServerName;
    }

    void virtualServerName(String name) {
        this.virtualServerName = name == null ? VirtualServers.DEFAULT : name;
    }

    /** What the virtual server's user keys mix in ({@link UserKeys#user(long, org.agrona.DirectBuffer, int, int)}). */
    public long userSalt() {
        return userSalt;
    }

    void userSalt(long salt) {
        this.userSalt = salt;
    }

    public Object handlerState() {
        return handlerState;
    }

    public void handlerState(Object state) {
        this.handlerState = state;
    }

    /** Simultaneous use: reservations in the cluster, for this worker (ADR 0023). */
    public SessionLimits sessionLimits() {
        return sessionLimits;
    }

    void sessionLimits(SessionLimits limits) {
        this.sessionLimits = limits;
    }

    DirectBuffer replyBuffer() {
        return replyBuffer;
    }

    int replyAttributesLength() {
        return reply.length() - RadiusPacket.HEADER_LENGTH;
    }
}

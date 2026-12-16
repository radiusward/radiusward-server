/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static io.radiusward.radius.codec.attributes.Ietf.CALLING_STATION_ID;
import static io.radiusward.radius.codec.attributes.Ietf.USER_NAME;

import io.radiusward.radius.codec.AccessResponses;
import io.radiusward.radius.codec.RadiusAuthenticator;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Decides Access-Requests taken from {@link AccessSlots#work}: calls the {@link AccessHandler}, builds the signed
 * reply into the slot and hands it back through {@link AccessSlots#done}. Several workers share the queue; each owns
 * its context and codec objects. A handler that throws or returns {@link AccessHandler#DROP} leaves the request
 * unanswered.
 */
final class AccessWorker extends SlotWorker {

    private static final Logger LOG = LogManager.getLogger(AccessWorker.class);

    private final AccessSlots slots;
    /** By virtual server: what its users' keys mix in (ADR 0074, V3); {@code default}'s only without any. */
    private volatile long[] userSalts = {0};
    /** By virtual server: its name, for the authentication log and traces (V4). */
    private volatile String[] virtualServerNames = {VirtualServers.DEFAULT};

    private final AccessHandler handler;
    private final AuthStats stats;
    private final AccessContext context = new AccessContext();
    private final AccessResponses responses = new AccessResponses(new RadiusAuthenticator());

    /** The virtual servers' salts by index, before the worker starts. */
    void userSalts(long[] salts) {
        this.userSalts = salts.clone();
    }

    /** The virtual servers (ADR 0074): their users' salts (V3) and names (V4), by index; before the worker starts. */
    void virtualServers(VirtualServers servers) {
        long[] salts = UserKeys.salts(userSalts, servers); // a removed one keeps its own: queued requests stay its
        String[] names =
                java.util.Arrays.copyOf(virtualServerNames, Math.max(virtualServerNames.length, servers.size()));
        for (VirtualServers.VirtualServer v : servers.all()) {
            names[v.index()] = v.name();
        }
        this.userSalts = salts;
        this.virtualServerNames = names;
    }

    AccessWorker(int index, AccessSlots slots, AccessHandler handler, AuthStats stats) {
        this(index, slots, handler, stats, SessionLimits.NONE);
    }

    AccessWorker(int index, AccessSlots slots, AccessHandler handler, AuthStats stats, SessionLimits limits) {
        super(index, slots.work, slots.done, slots.replyLength);
        context.sessionLimits(limits);
        this.slots = slots;
        this.handler = handler;
        this.stats = stats;
    }

    /** The handler threw, or the reply was larger than 4096 bytes: the request stays unanswered. */
    @Override
    int failed(int slot, RuntimeException e) {
        stats.increment(AuthStats.Counter.HANDLER_ERRORS);
        if (logFailure()) {
            LOG.warn("access request failed ({} times on worker {}): {}", failures(), index, e.toString());
        }
        return 0;
    }

    @Override
    int decide(int slot) {
        NasClient nas = slots.nas[slot];
        context.reset(slots.requests, AccessSlots.requestOffset(slot), slots.requestLength[slot], nas);
        int virtualServer = slots.virtualServer[slot]; // as its socket's slot says; other transports: default
        context.virtualServer(virtualServer);
        context.virtualServerName(virtualServerNames[virtualServer]); // the array's own string: no allocation
        context.userSalt(userSalts[virtualServer]);
        Tracer t = tracer;
        Tracer.Trace trace = t == null ? null : t.start(context.request(), nas, virtualServerNames[virtualServer]);
        if (trace != null) {
            trace.virtualServer = virtualServerNames[virtualServer];
        }
        context.trace(trace);
        int code = handler.handle(context);
        if (trace != null) {
            t.finish(trace, context.request(), nas, code, context.replyBuffer(), context.replyAttributesLength());
        }
        AuthLog log = authLog;
        if (log != null && (code == AccessHandler.ACCEPT || code == AccessHandler.REJECT)) {
            log.record(new AuthLog.Entry(
                    java.time.Instant.now(),
                    virtualServerNames[virtualServer],
                    nas.name(),
                    context.request().string(USER_NAME),
                    context.request().string(CALLING_STATION_ID),
                    code == AccessHandler.ACCEPT,
                    code == AccessHandler.REJECT
                            ? (context.reason() != null
                                    ? withoutTrailingColon(context.reason())
                                    : "credentials or method rejected")
                            : null));
        }
        switch (code) {
            case AccessHandler.ACCEPT -> stats.increment(AuthStats.Counter.ACCEPTED);
            case AccessHandler.REJECT -> {
                stats.increment(AuthStats.Counter.REJECTED);
                stats.rejected(context.reason());
            }
            case AccessHandler.CHALLENGE -> stats.increment(AuthStats.Counter.CHALLENGED);
            default -> {
                stats.increment(AuthStats.Counter.DROPPED);
                return 0;
            }
        }
        return responses.encode(
                context.request(),
                code,
                context.replyBuffer(),
                io.radiusward.radius.codec.RadiusPacket.HEADER_LENGTH,
                context.replyAttributesLength(),
                slots.replyViews[slot],
                0,
                nas.secret());
    }

    private volatile Tracer tracer;
    private volatile AuthLog authLog;

    /** The authentication log (ADR 0058); {@code null}: none. */
    void authLog(AuthLog log) {
        this.authLog = log;
    }

    /** A recorded cause such as {@code "user not in any store: "} without its trailing colon and spaces. */
    static String withoutTrailingColon(String reason) {
        int end = reason.length();
        while (end > 0 && (reason.charAt(end - 1) == ':' || Character.isWhitespace(reason.charAt(end - 1)))) {
            end--;
        }
        return reason.substring(0, end);
    }

    /** Per-request traces (ADR 0052); {@code null}: none. */
    void tracer(Tracer tracer) {
        this.tracer = tracer;
    }

    @Override
    public String roleName() {
        return "access-worker-" + index;
    }
}

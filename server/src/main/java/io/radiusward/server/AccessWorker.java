/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static io.radiusward.radius.codec.attributes.Ietf.CALLED_STATION_ID;
import static io.radiusward.radius.codec.attributes.Ietf.CALLING_STATION_ID;
import static io.radiusward.radius.codec.attributes.Ietf.NAS_PORT_ID;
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
    /** Who each virtual server is (ADR 0074): its users' salt (V3), its name in logs and traces (V4); shared. */
    private volatile VirtualServerDirectory directory =
            new VirtualServerDirectory(VirtualServers.only("0.0.0.0", 0, -1));

    private final AccessHandler handler;
    private final AuthStats stats;
    private final AccessContext context = new AccessContext();
    private final AccessResponses responses = new AccessResponses(new RadiusAuthenticator());

    /** The directory of the virtual servers, shared with the agents and CoA; before the worker starts. */
    void virtualServers(VirtualServerDirectory directory) {
        this.directory = directory;
    }

    private volatile VirtualServerStats virtualServerStats;

    /** Where it counts its decisions per virtual server (ADR 0074); before it starts. */
    void virtualServerStats(VirtualServerStats stats) {
        this.virtualServerStats = stats;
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
        VirtualServerDirectory.Entry who = directory.table().entry(virtualServer); // one read for the request
        context.virtualServerName(who.name()); // the entry's own string: no allocation
        context.authLog(authLog); // an abandoned EAP conversation is logged by whichever worker finds it
        context.userSalt(who.salt());
        Tracer t = tracer;
        Tracer.Trace trace = t == null ? null : t.start(context.request(), nas, who.name());
        if (trace != null) {
            trace.virtualServer = who.name();
            if (TacacsLink.tacacs(slots.route[slot])) { // a TACACS+ login, decided here as an Access-Request
                trace.protocol = AuthLog.TACACS;
                trace.note(
                        Tracer.Stage.TACACS,
                        "TACACS+ login from device " + nas.name() + ": the identity stores decide it as they decide"
                                + " a RADIUS login; the device gets PASS or FAIL, and what the user may run comes from the"
                                + " TACACS+ rules");
            }
        }
        context.trace(trace);
        int code;
        if (slots.unknownRealm[slot]) { // ADR 0079: a realm this server neither proxies nor decides: no store is asked
            context.reason(UNKNOWN_REALM);
            code = AccessHandler.REJECT;
        } else {
            code = handler.handle(context);
        }
        if (trace != null) {
            t.finish(trace, context.request(), nas, code, context.replyBuffer(), context.replyAttributesLength());
        }
        AuthLog log = authLog;
        if (log != null && (code == AccessHandler.ACCEPT || code == AccessHandler.REJECT)) {
            boolean tacacs = TacacsLink.tacacs(slots.route[slot]);
            log.record(new AuthLog.Entry(
                    java.time.Instant.now(),
                    who.name(),
                    nas.name(),
                    context.request().string(USER_NAME),
                    context.request().string(CALLING_STATION_ID),
                    code == AccessHandler.ACCEPT,
                    code == AccessHandler.REJECT
                            ? (context.reason() != null
                                    ? withoutTrailingColon(context.reason())
                                    : "credentials or method rejected")
                            : null,
                    tacacs ? AuthLog.TACACS : AuthLog.RADIUS, // its login, decided here
                    null,
                    context.method(),
                    nasPortType(context.request()),
                    store(context.found()),
                    groups(context.found()),
                    // a TACACS+ login gets no RADIUS reply: what the device allows comes from the TACACS+ rules
                    code == AccessHandler.ACCEPT && !tacacs
                            ? ReplySummary.of(context.replyBuffer(), context.replyAttributesLength())
                            : null,
                    code == AccessHandler.ACCEPT ? Boolean.valueOf(context.oneTimeCode()) : null,
                    context.request().string(NAS_PORT_ID), // where the device connected: the switch port
                    context.request().string(CALLED_STATION_ID))); // the AP (its MAC) and the SSID
        }
        VirtualServerStats perVirtualServer = virtualServerStats;
        if (perVirtualServer != null) {
            perVirtualServer.decided(virtualServer, code);
            perVirtualServer.nas().decided(nas, code); // per NAS entry, as the console shows
            if (nas.identifiesByMac()) { // and per device behind it (ADR 0077)
                perVirtualServer.nas().devices().decided(nas, DeviceIdentity.mac(context.request()), code);
            }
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

    /** The reason of a reject for a realm no entry names (ADR 0079): one string, nothing allocated per request. */
    static final String UNKNOWN_REALM = "realm not known here: ";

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

    /** RFC 2865 §5.41 NAS-Port-Type. */
    private static final int NAS_PORT_TYPE = 61;

    /** The store that found the user, for the log; {@code null} when none did. */
    static String store(UserDirectory.Found found) {
        return found == null ? null : found.store();
    }

    /** The user's groups, comma-separated, for the log; {@code null} when none or no user was found. */
    static String groups(UserDirectory.Found found) {
        if (found == null || found.user().groups().isEmpty()) {
            return null;
        }
        StringBuilder out = new StringBuilder();
        for (var g : found.user().groups()) {
            out.append(out.isEmpty() ? "" : ",").append(g.name());
        }
        return out.toString();
    }

    /** NAS-Port-Type names by value (RFC 2865 §5.41 and the IANA registry): the common ones, constants. */
    private static final String[] PORT_TYPES = new String[35];

    static {
        PORT_TYPES[0] = "Async";
        PORT_TYPES[1] = "Sync";
        PORT_TYPES[2] = "ISDN-Sync";
        PORT_TYPES[5] = "Virtual";
        PORT_TYPES[15] = "Ethernet";
        PORT_TYPES[16] = "xDSL";
        PORT_TYPES[17] = "Cable";
        PORT_TYPES[18] = "Wireless-Other";
        PORT_TYPES[19] = "Wireless-802.11";
        PORT_TYPES[30] = "PPPoA";
        PORT_TYPES[31] = "PPPoEoA";
        PORT_TYPES[32] = "PPPoEoE";
        PORT_TYPES[33] = "PPPoEoVLAN";
        PORT_TYPES[34] = "PPPoEoQinQ";
    }

    /** A request's NAS-Port-Type, named for the log: a constant for the common ones; {@code null} without one. */
    static String nasPortType(io.radiusward.radius.codec.RadiusPacket request) {
        int at = request.findAttribute(NAS_PORT_TYPE);
        if (at < 0 || request.valueLength(at) != 4) {
            return null;
        }
        int value = request.buffer().getInt(request.valueOffset(at), java.nio.ByteOrder.BIG_ENDIAN);
        String name = value >= 0 && value < PORT_TYPES.length ? PORT_TYPES[value] : null;
        return name != null ? name : "other"; // the IANA registry's others are rare on today's networks
    }
}

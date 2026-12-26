/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static io.radiusward.radius.codec.attributes.Ietf.CALLING_STATION_ID;
import static io.radiusward.radius.codec.attributes.Ietf.STATE;

import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.StoreUnavailableException;
import io.radiusward.eap.EapPacket;
import io.radiusward.radius.codec.AccessRequests;
import io.radiusward.radius.codec.RadiusPacket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * EAP in RADIUS (RFC 3748, RFC 3579; ADR 0026): finds the conversation of an EAP response by its State, runs a round
 * of its method (started after the Identity response, switched on a Nak), and keeps the conversation for the next
 * round. A tunnel's inner user is authorized in place of the outer one (ADR 0029), or answered by its realm's home
 * server (ADR 0044). On success the reply carries EAP-Success and the MSK as MS-MPPE keys.
 */
final class EapAuthenticator {

    /** {@link #authenticate}: the home server of the inner user's realm answered; its reply is already written. */
    static final UserDirectory.Authorization ANSWERED = UserDirectory.Authorization.of(AccessHandler.ACCEPT);

    private final Supplier<AuthStores> stores; // replaced by a reload (ADR 0054)
    private final Supplier<InnerProxy> innerProxy;
    private final LongSupplier clockMillis;
    private final AuthMetrics metrics;
    private final UserDirectory directory;
    private final InnerCredentials inner;
    private final MsChapAuthenticator msChap;
    private final OnceLogger once;
    private final EapConversations conversations;

    EapAuthenticator(
            Supplier<AuthStores> stores,
            Supplier<InnerProxy> innerProxy,
            LongSupplier clockMillis,
            AuthMetrics metrics,
            UserDirectory directory,
            InnerCredentials inner,
            MsChapAuthenticator msChap,
            OnceLogger once) {
        this.stores = stores;
        this.innerProxy = innerProxy;
        this.clockMillis = clockMillis;
        this.metrics = metrics;
        this.directory = directory;
        this.inner = inner;
        this.msChap = msChap;
        this.once = once;
        this.conversations = new EapConversations(stores.get().eap().conversations());
    }

    /**
     * A round of the conversation for the authorized outer user {@code a}: {@link AccessHandler#CHALLENGE} (with the
     * next request), {@link AccessHandler#REJECT} or {@link AccessHandler#DROP} as {@code Authorization.of(code)};
     * when the method succeeded, the authorization to go on with (the inner user's for a tunnel), or {@link #ANSWERED}.
     */
    UserDirectory.Authorization authenticate(AuthRequest auth, UserDirectory.Authorization a) {
        int round = round(auth, a.found(), a.authType(), a.passwords());
        if (round != AccessHandler.ACCEPT) {
            return UserDirectory.Authorization.of(round);
        }
        EapConversations.Conversation c = auth.eap.conversation;
        String innerUser = c.method == null ? null : c.method.innerIdentity();
        InnerProxy p = innerProxy.get();
        if (innerUser != null && p != null && p.realm(innerUser) != null) {
            if (c.proxiedReply == null) {
                return UserDirectory.Authorization.of(AccessHandler.REJECT); // no verdict from it in this conversation
            }
            writeSuccess(auth, AccessRequests.METHOD_EAP);
            auth.context().reply().rawAttributes(new UnsafeBuffer(c.proxiedReply), 0, c.proxiedReply.length);
            return ANSWERED;
        }
        if (innerUser != null) { // a tunnel: the inner user is the one authorized (ADR 0029)
            return directory.authorize(auth, innerUser, c.method.innerOptional());
        }
        return a;
    }

    /**
     * Reads the EAP response and finds its conversation: a new one for an Identity response without State, the one
     * the State names otherwise. {@link #ACCEPT} to go on; a malformed packet is discarded ({@link #DROP}), an
     * unknown or used State is rejected.
     */
    int begin(AuthRequest auth) {
        AccessContext context = auth.context();
        RadiusPacket request = context.request();
        EapPacket eap = EapPacket.from(request);
        if (eap == null || eap.code() != EapPacket.CODE_RESPONSE) {
            return AccessHandler.DROP; // RFC 3579 §2.6.2: silently discard
        }
        AuthRequest.EapRound round = auth.eap;
        round.packet = eap;
        int at = request.findAttribute(STATE);
        if (at < 0) {
            if (eap.type() != EapPacket.TYPE_IDENTITY) {
                traceBecause(
                        context, "EAP response without State that is not an Identity: no conversation to continue");
                return AccessHandler.REJECT;
            }
            String identity = new String(eap.data(), StandardCharsets.UTF_8)
                    .replace("\0", "")
                    .trim();
            if (identity.isEmpty()) {
                traceBecause(context, "EAP Identity response is empty");
                return AccessHandler.REJECT;
            }
            round.conversation = new EapConversations.Conversation(context.nas().name(), identity);
            round.conversation.station = request.string(CALLING_STATION_ID);
            round.conversation.virtualServer = context.virtualServerName();
            sweepAbandoned(context);
            return AccessHandler.ACCEPT;
        }
        byte[] state = request.octets(STATE);
        round.state = state;
        round.conversation = conversations.take(state, context.nas().name(), clockMillis.getAsLong());
        sweepAbandoned(context); // every round sweeps too: a quiet network still logs the ones given up
        if (round.conversation == null) {
            traceBecause(
                    context,
                    "EAP State unknown, already used or expired: the conversation is gone"
                            + " (timed out, or continued on another RADIUS server)");
            return AccessHandler.REJECT;
        }
        return AccessHandler.ACCEPT;
    }

    /**
     * One round of the conversation's method: starts it after the Identity response, follows a Nak, or gives the
     * method the peer's response. Returns {@link #CHALLENGE} with the next request and a new State, {@link #ACCEPT}
     * when the method succeeded, {@link #REJECT} when it failed, {@link #DROP} when the table is full or the response
     * answers another request.
     */
    private int round(AuthRequest auth, UserDirectory.Found found, String authType, List<AttributeItem> passwords) {
        AccessContext context = auth.context();
        AuthRequest.EapRound round = auth.eap;
        EapPacket eap = round.packet;
        EapConversations.Conversation c = round.conversation;
        Tracer.Trace trace = context.trace();
        if (trace != null) { // the rounds of one conversation share an id, numbered from 1
            if (c.traceId == null && !trace.overCap) { // past the cap: only a conversation traced already goes on
                c.traceId = Tracer.conversationId(clockMillis.getAsLong());
            }
            trace.conversation = c.traceId;
            trace.round = c.rounds + 1;
        }
        if (authType.equalsIgnoreCase("Accept")) {
            if (trace != null) {
                trace.note("EAP not run: the user's Auth-Type is Accept");
            }
            return AccessHandler.ACCEPT; // no credential to check: EAP-Success right away
        }
        AuthStores stores = this.stores.get();
        EapMethod.Credentials credentials = new EapMethod.Credentials(
                passwords, stores.chap().getOrDefault(found.store(), false), new EapMethod.InnerAuth() {
                    @Override
                    public EapMethod.Inner msChapV2(String user, EapMethod.MsChapV2 exchange) {
                        return traceInner(context, "MS-CHAPv2", user, inner.msChapV2(auth, user, exchange));
                    }

                    @Override
                    public EapMethod.Inner password(String user, byte[] password) {
                        return traceInner(context, "password (PAP)", user, inner.password(auth, user, password));
                    }

                    @Override
                    public EapMethod.Inner chap(String user, int identifier, byte[] challenge, byte[] response) {
                        return traceInner(
                                context, "CHAP", user, inner.chap(auth, user, identifier, challenge, response));
                    }

                    @Override
                    public EapMethod.Inner msChapV1(String user, byte[] challenge, byte[] ntResponse) {
                        return traceInner(
                                context, "MS-CHAP", user, inner.msChap(auth, user, challenge, ntResponse, false));
                    }

                    @Override
                    public EapMethod.Subscriber subscriber(String imsi) {
                        return simSubscriber(auth, imsi);
                    }

                    @Override
                    public long nextSqn(String imsi, long floor) {
                        byte[] name = imsi.getBytes(StandardCharsets.US_ASCII);
                        return context.sessionLimits()
                                .nextSqn(UserKeys.user(new UnsafeBuffer(name), 0, name.length), floor);
                    }
                });
        EapMethod.Step step;
        String innerBefore = c.method == null ? null : c.method.innerIdentity();
        if (c.method == null) {
            c.method = stores.eap().create(EapConfig.type(stores.eap().methods().get(0)), c.identity);
            if (c.method == null) {
                return AccessHandler.REJECT; // not reached: configuration refuses TLS methods without a certificate
            }
            if (trace != null) {
                trace.note("EAP identity " + c.identity + ": a new conversation, "
                        + StoreAccessHandler.eapName(c.method.type()) + " offered first");
                c.method.trace(trace);
            }
            step = c.method.start(eap.identifier() + 1, credentials);
        } else if (eap.identifier() != c.identifier) {
            if (trace != null) {
                trace.note("EAP response to an earlier request (identifier " + eap.identifier() + ", expected "
                        + c.identifier + "): not answered");
            }
            return AccessHandler.DROP; // a response to an earlier request
        } else if (eap.type() == EapPacket.TYPE_NAK) {
            EapMethod offered = null;
            for (byte t : eap.data()) {
                int type = t & 0xFF;
                if (type != c.method.type()
                        && stores.eap().methods().stream().anyMatch(m -> EapConfig.type(m) == type)) {
                    offered = stores.eap().create(type, c.identity);
                    break;
                }
            }
            if (offered == null || c.rounds > 1) {
                if (trace != null) {
                    trace.because(
                            offered == null
                                    ? "EAP Nak: the device wants " + nakText(eap.data())
                                            + ", none of which this server offers"
                                    : "EAP Nak after " + StoreAccessHandler.eapName(c.method.type()) + " had begun");
                }
                return AccessHandler.REJECT; // nothing both sides support, or a Nak after the method began
            }
            if (trace != null) {
                trace.note("EAP Nak: the device does not do " + StoreAccessHandler.eapName(c.method.type())
                        + " and asks for " + nakText(eap.data()) + "; " + StoreAccessHandler.eapName(offered.type())
                        + " started");
                offered.trace(trace);
            }
            c.method = offered;
            step = c.method.start(eap.identifier() + 1, credentials);
        } else if (eap.type() != c.method.type()) {
            if (trace != null) {
                trace.because("EAP response of " + StoreAccessHandler.eapName(eap.type()) + " in a conversation of "
                        + StoreAccessHandler.eapName(c.method.type()));
            }
            return AccessHandler.REJECT;
        } else {
            c.method.trace(trace);
            try {
                step = c.method.process(eap.identifier(), eap.data(), credentials);
            } finally {
                c.method.trace(null);
            }
        }
        c.method.trace(null);
        if (trace != null) {
            String innerNow = c.method.innerIdentity();
            if (innerBefore == null && innerNow != null) {
                trace.note("tunnel up: inner identity " + innerNow);
            }
        }
        if (step.unavailable()) {
            metrics.eapOutcome(c.method.type(), AuthMetrics.STORE_UNAVAILABLE);
            // the inner credential cannot be checked now: keep the conversation for the peer's retransmission
            if (round.state != null) {
                conversations.putBack(round.state, c, clockMillis.getAsLong());
            }
            return AccessHandler.DROP;
        }
        if (++c.rounds > stores.eap().maxRounds()) {
            metrics.eapOutcome(c.method.type(), AuthMetrics.TOO_MANY_ROUNDS);
            if (trace != null) {
                trace.because("EAP: " + StoreAccessHandler.eapName(c.method.type()) + " took more than "
                        + stores.eap().maxRounds() + " rounds (auth.eap.max.rounds)");
            }
            return AccessHandler.REJECT;
        }
        if (step.done()) {
            round.msk = step.msk();
            metrics.eapOutcome(c.method.type(), step.success() ? AuthMetrics.SUCCEEDED : AuthMetrics.FAILED);
            if (trace != null) {
                String name = StoreAccessHandler.eapName(c.method.type());
                if (step.success()) {
                    trace.note("EAP: " + name + " succeeded in " + c.rounds + (c.rounds == 1 ? " round" : " rounds"));
                } else if (!trace.reason) {
                    trace.because("EAP: " + name + " failed in round " + c.rounds);
                }
            }
            return step.success() ? AccessHandler.ACCEPT : AccessHandler.REJECT;
        }
        long now = clockMillis.getAsLong();
        c.identifier = (eap.identifier() + 1) & 0xFF;
        c.expires = now + stores.eap().timeout().toMillis();
        c.lastRound = now;
        byte[] state = conversations.put(c, now);
        if (state == null) {
            once.warn("eap-full", "EAP conversations full (auth.eap.conversations): new rounds are not answered", null);
            return AccessHandler.DROP;
        }
        EapPacket.request(c.identifier, c.method.type(), step.request()).writeTo(context.reply());
        context.reply().attribute(STATE, state);
        if (trace != null) {
            int bytes = step.request().length;
            trace.note("EAP round " + c.rounds + " of " + StoreAccessHandler.eapName(c.method.type()) + ": " + bytes
                    + (bytes == 1 ? " byte" : " bytes") + " to the device, waiting for its answer");
        }
        return AccessHandler.CHALLENGE;
    }

    /** Whether this conversation's method (or the one it will start, or a Nak asks for) needs no store entry. */
    boolean outerOptional(AuthRequest auth) {
        AuthStores stores = this.stores.get();
        AuthRequest.EapRound round = auth.eap;
        EapConversations.Conversation c = round.conversation;
        if (c.method != null) {
            if (round.packet.type() == EapPacket.TYPE_NAK) {
                for (byte t : round.packet.data()) {
                    if (stores.eap().outerOptional(t & 0xFF)) {
                        return true;
                    }
                }
            }
            return stores.eap().outerOptional(c.method.type());
        }
        return stores.eap().outerOptional(EapConfig.type(stores.eap().methods().get(0)));
    }

    /** EAP-Success and, for methods that derive one, the MSK as MS-MPPE keys (RFC 3748 §7.10, RFC 2548). */
    void writeSuccess(AuthRequest auth, int method) {
        AccessContext context = auth.context();
        AuthRequest.EapRound round = auth.eap;
        if (method != AccessRequests.METHOD_EAP || round.packet == null) {
            return;
        }
        EapPacket.success(round.packet.identifier()).writeTo(context.reply());
        if (round.msk != null && round.msk.length >= 64) {
            msChap.writeMppeKeys(context, Arrays.copyOfRange(round.msk, 32, 64), Arrays.copyOfRange(round.msk, 0, 32));
        }
    }

    /** Conversations in the table (for {@code /state} and tests). */
    int conversations() {
        return conversations.size();
    }

    /** A SIM subscriber's check items by IMSI, from the stores of this NAS entry; keys are checked here once. */
    EapMethod.Subscriber simSubscriber(AuthRequest auth, String imsi) {
        AccessContext context = auth.context();
        UserDirectory.Found found;
        try {
            found = directory.find(auth.caches(), context.nas().name(), imsi);
        } catch (StoreUnavailableException e) {
            once.warn("unavailable:" + e.getMessage(), "identity store unavailable, requests are not answered: {}", e);
            StoreAccessHandler.because(context, "identity store unavailable: ", e.getMessage());
            return new EapMethod.Subscriber(AccessHandler.DROP, List.of());
        }
        if (found == null) {
            StoreAccessHandler.because(context, "SIM subscriber not in any store: ", imsi);
            return new EapMethod.Subscriber(AccessHandler.REJECT, List.of());
        }
        try {
            if (!SimSubscriber.of(found.user().check()).gsm()) {
                once.warn(
                        "sim-keys:" + found.store(),
                        "store {}: SIM subscribers need SIM-Ki and SIM-OPc (or "
                                + "SIM-OP), or three stored triplets; COMP128 is not supported",
                        found.store());
                StoreAccessHandler.because(context, "no usable SIM keys for ", imsi);
                return new EapMethod.Subscriber(AccessHandler.REJECT, List.of());
            }
        } catch (IllegalArgumentException e) {
            once.warn(
                    "sim-keys-bad:" + found.store(), "store {}: {}", found.store(), e.getMessage()); // never the value
            StoreAccessHandler.because(context, "SIM keys not understood for ", imsi);
            return new EapMethod.Subscriber(AccessHandler.REJECT, List.of());
        }
        return new EapMethod.Subscriber(AccessHandler.ACCEPT, found.user().check());
    }

    /** The next time a worker sweeps expired conversations (milliseconds): at most once a second. */
    private final java.util.concurrent.atomic.AtomicLong nextSweep = new java.util.concurrent.atomic.AtomicLong();

    /**
     * Logs the conversations whose device stopped answering (ADR 0058, amended): without it a device that gives up in
     * the TLS handshake, because it does not trust the server's certificate, left no trace in the log.
     */
    void sweepAbandoned(AccessContext context) {
        long now = clockMillis.getAsLong();
        long next = nextSweep.get();
        if (now < next || !nextSweep.compareAndSet(next, now + 1000)) {
            return;
        }
        AuthLog log = context.authLog();
        conversations.sweepExpired(now, c -> {
            if (c.method != null) {
                metrics.eapOutcome(c.method.type(), AuthMetrics.ABANDONED);
            }
            if (log != null && c.traceId != null && log.keepsTraces()) { // its traced rounds get their ending
                log.trace(abandonedTrace(c, now));
            }
            if (log != null) {
                log.record(new AuthLog.Entry(
                        java.time.Instant.ofEpochMilli(c.lastRound),
                        c.virtualServer,
                        c.nas,
                        c.identity,
                        c.station,
                        false,
                        abandoned(c),
                        AuthLog.RADIUS,
                        null,
                        c.method == null ? "EAP" : StoreAccessHandler.eapName(c.method.type()),
                        null));
            }
        });
    }

    /** The ending of a traced conversation its device gave up: one more row with the rounds it closes. */
    static Tracer.Row abandonedTrace(EapConversations.Conversation c, long now) {
        return new Tracer.Row(
                java.time.Instant.ofEpochMilli(now),
                c.virtualServer,
                null,
                c.identity,
                c.station,
                c.nas,
                "abandoned",
                0,
                null,
                TraceText.stepsJson(List.<String[]>of(new String[] {
                    "eap",
                    "EAP " + abandoned(c) + "; the device's last answer was " + (now - c.lastRound) / 1000 + " s before"
                })),
                null,
                c.traceId,
                c.rounds + 1);
    }

    /** Where the device stopped answering, in words. */
    static String abandoned(EapConversations.Conversation c) {
        if (c.method == null) {
            return "abandoned before an EAP method was chosen";
        }
        String inner = c.method.innerIdentity();
        if (inner != null) {
            return "abandoned inside the tunnel, as " + inner;
        }
        return switch (c.method.type()) {
            case 13, 21, 25, 55 -> "abandoned in the TLS handshake (did the device trust the server certificate?)";
            default -> "abandoned during " + StoreAccessHandler.eapName(c.method.type());
        };
    }

    /** A step that explains a reject, when the request is traced; nothing allocated otherwise. */
    private static void traceBecause(AccessContext context, String step) {
        Tracer.Trace trace = context.trace();
        if (trace != null) {
            trace.because(step);
        }
    }

    /** The inner method's result, noted when the request is traced, then returned as it was. */
    private static EapMethod.Inner traceInner(AccessContext context, String method, String user, EapMethod.Inner r) {
        Tracer.Trace trace = context.trace();
        if (trace != null && r != null) {
            trace.note("inner " + method + " for " + user + ": "
                    + switch (r.code()) {
                        case AccessHandler.ACCEPT -> "right";
                        case AccessHandler.REJECT -> "wrong";
                        case AccessHandler.DROP -> "not checked now (a store or its verifier unavailable)";
                        default -> "answered " + r.code();
                    });
        }
        return r;
    }

    /** The methods a Nak asks for, by name. */
    private static String nakText(byte[] types) {
        StringBuilder out = new StringBuilder();
        for (byte t : types) {
            out.append(out.isEmpty() ? "" : ", ").append(StoreAccessHandler.eapName(t & 0xFF));
        }
        return out.isEmpty() ? "nothing" : out.toString();
    }
}

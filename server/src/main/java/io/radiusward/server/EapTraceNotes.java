/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

/**
 * What an EAP conversation's trace says about each round (ADR 0052, amended), apart from the conversation's flow in
 * {@link EapAuthenticator}. Every method does nothing for a request that is not traced ({@code trace} {@code null}),
 * so an untraced round allocates nothing.
 */
final class EapTraceNotes {

    private EapTraceNotes() {}

    /**
     * The round's place in its conversation: the rounds of one conversation share an id, numbered from 1. Past the cap
     * only a conversation traced from its start goes on ({@link Tracer.Trace#overCap}).
     */
    static void round(Tracer.Trace trace, EapConversations.Conversation c, long nowMillis) {
        if (trace == null) {
            return;
        }
        if (c.traceId == null && !trace.overCap) {
            c.traceId = Tracer.conversationId(nowMillis);
        }
        trace.conversation = c.traceId;
        trace.round = c.rounds + 1;
    }

    static void authTypeAccept(Tracer.Trace trace) {
        if (trace != null) {
            trace.note(Tracer.Stage.EAP, "EAP not run: the user's Auth-Type is Accept");
        }
    }

    static void started(Tracer.Trace trace, String identity, int method) {
        if (trace != null) {
            trace.note(
                    Tracer.Stage.EAP,
                    "EAP identity " + identity + ": a new conversation, " + StoreAccessHandler.eapName(method)
                            + " offered first");
        }
    }

    static void earlierResponse(Tracer.Trace trace, int identifier, int expected) {
        if (trace != null) {
            trace.note(
                    Tracer.Stage.EAP,
                    "EAP response to an earlier request (identifier " + identifier + ", expected " + expected
                            + "): not answered");
        }
    }

    /** A Nak refused: none of the methods it asks for is offered, or it came after the method had begun. */
    static void nakRefused(Tracer.Trace trace, byte[] asked, boolean noneOffered, int method) {
        if (trace != null) {
            trace.because(
                    noneOffered
                            ? "EAP Nak: the device wants " + nakText(asked) + ", none of which this server offers"
                            : "EAP Nak after " + StoreAccessHandler.eapName(method) + " had begun");
        }
    }

    static void nakFollowed(Tracer.Trace trace, int refused, byte[] asked, int started) {
        if (trace != null) {
            trace.note(
                    Tracer.Stage.EAP,
                    "EAP Nak: the device does not do " + StoreAccessHandler.eapName(refused) + " and asks for "
                            + nakText(asked) + "; " + StoreAccessHandler.eapName(started) + " started");
        }
    }

    static void otherMethod(Tracer.Trace trace, int answered, int method) {
        if (trace != null) {
            trace.because("EAP response of " + StoreAccessHandler.eapName(answered) + " in a conversation of "
                    + StoreAccessHandler.eapName(method));
        }
    }

    /** The tunnel's inner identity, the round it first appears. */
    static void tunnelUp(Tracer.Trace trace, String innerBefore, String innerNow) {
        if (trace != null && innerBefore == null && innerNow != null) {
            trace.note(Tracer.Stage.TUNNEL, "tunnel up: inner identity " + innerNow);
        }
    }

    static void tooManyRounds(Tracer.Trace trace, int method, int maxRounds) {
        if (trace != null) {
            trace.because("EAP: " + StoreAccessHandler.eapName(method) + " took more than " + maxRounds
                    + " rounds (auth.eap.max.rounds)");
        }
    }

    /** The method's end; a failure only when no step has said why already. */
    static void done(Tracer.Trace trace, int method, int rounds, boolean success, String reason) {
        if (trace == null) {
            return;
        }
        String name = StoreAccessHandler.eapName(method);
        if (success) {
            trace.note(
                    Tracer.Stage.EAP,
                    "EAP: " + name + " succeeded in " + rounds + (rounds == 1 ? " round" : " rounds"));
        } else if (!trace.reason) {
            trace.because("EAP: " + name + " failed in round " + rounds
                    + (reason == null ? "" : ": " + AccessWorker.withoutTrailingColon(reason)));
        }
    }

    static void challenge(Tracer.Trace trace, int rounds, int method, int bytes) {
        if (trace != null) {
            trace.note(
                    Tracer.Stage.EAP,
                    "EAP round " + rounds + " of " + StoreAccessHandler.eapName(method) + ": " + bytes
                            + (bytes == 1 ? " byte" : " bytes") + " to the device, waiting for its answer");
        }
    }

    /** A step that explains a reject, when the request is traced. */
    static void because(AccessContext context, String step) {
        Tracer.Trace trace = context.trace();
        if (trace != null) {
            trace.because(step);
        }
    }

    /** The inner method's result, noted when the request is traced, then returned as it was. */
    static EapMethod.Inner inner(AccessContext context, String method, String user, EapMethod.Inner r) {
        Tracer.Trace trace = context.trace();
        if (trace != null && r != null) {
            trace.note(
                    Tracer.Stage.TUNNEL,
                    "inner " + method + " for " + user + ": "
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
    static String nakText(byte[] types) {
        StringBuilder out = new StringBuilder();
        for (byte t : types) {
            out.append(out.isEmpty() ? "" : ", ").append(StoreAccessHandler.eapName(t & 0xFF));
        }
        return out.isEmpty() ? "nothing" : out.toString();
    }
}

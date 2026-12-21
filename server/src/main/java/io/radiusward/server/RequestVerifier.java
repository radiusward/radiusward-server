/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.radius.codec.AccessRequests;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusPacket;

/**
 * Whether a request proves it comes from its NAS entry: the Request Authenticator of an Accounting-Request and the
 * Message-Authenticator as the entry's policy asks (RFC 2866, RFC 3579, RFC 5997). A verdict is an {@code int}, a status
 * and for accounting whether the answer carries a Message-Authenticator; the agents count it their way. No I/O and no
 * allocation: it sits on the packet path, and a test checks every rule with packets alone.
 *
 * <p>Not thread-safe: one per agent thread, like its {@link RadiusAuthenticator}.
 */
final class RequestVerifier {

    static final int OK = 0;
    static final int AUTHENTICATOR_FAILED = 1;
    static final int MESSAGE_AUTHENTICATOR_MISSING = 2;
    static final int MESSAGE_AUTHENTICATOR_FAILED = 3;

    /** In an {@link #OK} verdict of {@link #accounting}: the answer carries a Message-Authenticator. */
    static final int RESPOND_WITH_MESSAGE_AUTHENTICATOR = 0x100;

    private final RadiusAuthenticator authenticator;

    RequestVerifier(RadiusAuthenticator authenticator) {
        this.authenticator = authenticator;
    }

    /** The status of a verdict, without its flags. */
    static int status(int verdict) {
        return verdict & 0xFF;
    }

    /**
     * An Accounting-Request: its Request Authenticator, then a Message-Authenticator as the entry's policy asks: OFF
     * ignores one, OPTIONAL checks one that is there, REQUIRED needs one (counted as failed when it is missing). The
     * answer carries one when the policy is REQUIRED, or OPTIONAL and the request had one.
     */
    int accounting(RadiusPacket packet, NasClient nas) {
        byte[] secret = nas.secret();
        if (!authenticator.verifyAccountingRequest(packet, secret)) {
            return AUTHENTICATOR_FAILED;
        }
        boolean hasMa = packet.hasMessageAuthenticator();
        NasClient.MessageAuthenticatorPolicy policy = nas.messageAuthenticator();
        if (policy != NasClient.MessageAuthenticatorPolicy.OFF
                && (hasMa || policy == NasClient.MessageAuthenticatorPolicy.REQUIRED)
                && (!hasMa || !authenticator.verifyRequestMessageAuthenticator(packet, secret))) {
            return MESSAGE_AUTHENTICATOR_FAILED;
        }
        boolean respondWithMa = policy == NasClient.MessageAuthenticatorPolicy.REQUIRED
                || (policy == NasClient.MessageAuthenticatorPolicy.OPTIONAL && hasMa);
        return respondWithMa ? OK | RESPOND_WITH_MESSAGE_AUTHENTICATOR : OK;
    }

    /**
     * An Access-Request: a Message-Authenticator as the entry's access policy asks, and always when it carries an
     * EAP-Message (RFC 3579 §3.2); a present one is checked unless the policy is OFF and no EAP needs it.
     */
    int access(RadiusPacket packet, NasClient nas) {
        boolean hasMa = packet.hasMessageAuthenticator();
        NasClient.MessageAuthenticatorPolicy policy = nas.accessMessageAuthenticator();
        boolean required = policy == NasClient.MessageAuthenticatorPolicy.REQUIRED
                || packet.findAttribute(AccessRequests.EAP_MESSAGE) >= 0;
        if (!hasMa && required) {
            return MESSAGE_AUTHENTICATOR_MISSING;
        }
        if (hasMa
                && (policy != NasClient.MessageAuthenticatorPolicy.OFF || required)
                && !authenticator.verifyRequestMessageAuthenticator(packet, nas.secret())) {
            return MESSAGE_AUTHENTICATOR_FAILED;
        }
        return OK;
    }

    /** What {@link #verify} checks. */
    static final int KIND_ACCOUNTING = 0;

    static final int KIND_ACCESS = 1;
    static final int KIND_STATUS_SERVER = 2;

    private int verdict;

    /**
     * Checks a request of {@code kind} against {@code nas}; when that fails and the entry's previous secret is still
     * accepted (ADR 0074, V2c), against the entry with the previous secret. Returns the entry the request goes on
     * with, its previous-secret twin included, so the reply is signed with the secret the request came with; the
     * verdict is {@link #verdict()}. Counts which secret the request came with. Allocation-free.
     */
    NasClient verify(int kind, RadiusPacket packet, NasClient nas) {
        usedPrevious = false;
        int v = check(kind, packet, nas);
        NasClient.PreviousSecret previous = nas.previous();
        if (previous != null) {
            if (status(v) == OK) {
                previous.countCurrent();
            } else if (previous.accepted(System.currentTimeMillis())) {
                int old = check(kind, packet, previous.entry());
                if (status(old) == OK) {
                    previous.countPrevious();
                    usedPrevious = true;
                    this.verdict = old;
                    return previous.entry();
                }
            }
        }
        this.verdict = v;
        return nas;
    }

    private boolean usedPrevious;

    /** Whether the last {@link #verify} succeeded with the entry's previous secret (a rotation's overlap). */
    boolean usedPrevious() {
        return usedPrevious;
    }

    /** The verdict of the last {@link #verify}. */
    int verdict() {
        return verdict;
    }

    private int check(int kind, RadiusPacket packet, NasClient nas) {
        return switch (kind) {
            case KIND_ACCOUNTING -> accounting(packet, nas);
            case KIND_ACCESS -> access(packet, nas);
            default -> statusServer(packet, nas);
        };
    }

    /** A Status-Server: a valid Message-Authenticator, whatever the entry's policy (RFC 5997 §3). */
    int statusServer(RadiusPacket packet, NasClient nas) {
        if (!packet.hasMessageAuthenticator()) {
            return MESSAGE_AUTHENTICATOR_MISSING;
        }
        return authenticator.verifyRequestMessageAuthenticator(packet, nas.secret())
                ? OK
                : MESSAGE_AUTHENTICATOR_FAILED;
    }
}

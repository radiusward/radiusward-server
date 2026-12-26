/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import io.radiusward.radius.codec.AccessRequests;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacketEncoder;
import io.radiusward.radius.dictionary.Dictionary;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * A test of a login (ADR 0074, V5g): how a virtual server would decide a PAP Access-Request of a user from one of its
 * NAS entries, decided by its own handler as a request from the network is, and told step by step as a trace tells it
 * (the store that knew the user, groups, checks, limits, pools, rules, the reply). Nothing reaches the network or the
 * cluster: an address is not leased from a pool, a place is not held for Simultaneous-Use, the authentication log is
 * not written. Secrets are never in the steps.
 */
final class LoginTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * What the virtual server would answer.
     *
     * @param decision {@code Access-Accept}, {@code Access-Reject}, {@code Access-Challenge} (it would ask for more,
     *     such as a one-time code) or {@code no answer}
     * @param reason why not, when it says (as the authentication log would); empty otherwise
     * @param steps how it was decided, one line each, the request's and the reply's attributes included
     */
    record Result(String decision, String reason, List<String> steps) {}

    private LoginTest() {}

    static Result run(
            AccessHandler handler,
            Dictionary dictionary,
            NasClient nas,
            VirtualServers.VirtualServer v,
            long salt,
            String user,
            String password,
            Map<String, String> attributes) {
        byte[] secret = nas.secret().length > 0 ? nas.secret() : "login-test".getBytes(StandardCharsets.US_ASCII);
        UnsafeBuffer packet = new UnsafeBuffer(new byte[4096]);
        byte[] authenticator = new byte[16];
        RANDOM.nextBytes(authenticator);
        RadiusPacketEncoder request = new RadiusPacketEncoder()
                .wrap(packet, 0)
                .header(RadiusCode.ACCESS_REQUEST, 1)
                .authenticator(authenticator)
                .attribute(1, user);
        byte[] plain = password.getBytes(StandardCharsets.UTF_8);
        UnsafeBuffer hidden = new UnsafeBuffer(new byte[160]);
        int length = new AccessRequests()
                .encryptUserPassword(
                        new UnsafeBuffer(plain),
                        0,
                        plain.length,
                        new UnsafeBuffer(authenticator),
                        0,
                        secret,
                        hidden,
                        0);
        if (length < 0) {
            return new Result("not tested", "the password is longer than 128 bytes", List.of());
        }
        request.attribute(2, hidden, 0, length);
        attributes.forEach((name, value) -> { // Called-Station-Id, Calling-Station-Id, NAS-Identifier, …
            var def = dictionary == null ? null : dictionary.find(name);
            if (def != null && def.vendorId() == 0 && def.number() < 256) {
                request.attribute(def.number(), value);
            }
        });
        int ma = request.messageAuthenticator();
        int total = request.finish();
        new RadiusAuthenticator().signAccessRequest(packet, 0, total, ma, secret);

        AccessContext context = new AccessContext();
        NasClient asked = nas.secret().length > 0 ? nas : nas.withSecret(secret);
        context.reset(packet, 0, total, asked);
        context.virtualServer(v.index());
        context.virtualServerName(v.name());
        context.userSalt(salt);
        AtomicInteger limit = new AtomicInteger(-1);
        context.sessionLimits((userKey, deviceKey, maxDevices) -> { // a test holds no place
            limit.set(maxDevices);
            return SessionLimits.GRANTED;
        });
        context.dry(true);
        Tracer.Trace trace = new Tracer.Trace();
        trace.virtualServer = v.name();
        context.trace(trace);
        Tracer tracer = Tracer.from(Config.of(Map.of()), dictionary);
        trace.note(Tracer.Stage.REQUEST, "request: " + tracer.attributes(packet, 20, total));
        int code = handler.handle(context);
        if (limit.get() >= 0) {
            trace.note(
                    Tracer.Stage.CHECK, "Simultaneous-Use: at most " + limit.get() + " at once; not counted in a test");
        }
        String text = tracer.render(
                trace, context.request(), asked, code, context.replyBuffer(), context.replyAttributesLength());
        List<String> steps = new ArrayList<>(List.of(text.split("\n  ")));
        steps.removeFirst(); // the summary line: the decision below says it
        String decision = code == AccessHandler.DROP ? "no answer" : RadiusCode.name(code);
        String reason = context.reason() == null ? "" : context.reason().replaceAll(":\\s*$", "");
        return new Result(decision, reason, List.copyOf(steps));
    }
}

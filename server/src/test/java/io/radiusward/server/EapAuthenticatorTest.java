/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.eap.EapPacket;
import java.util.List;
import java.util.Map;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/** EAP in RADIUS: conversations, rounds, failures, bounds and SIM subscribers (RFC 3579, ADR 0026). */
class EapAuthenticatorTest extends HandlerFixture {

    @Test
    void eapMd5ConversationEndsInSuccessWithTheUsersReplyItems() throws Exception {
        main.user(
                "alice", List.of(item("Cleartext-Password", ":=", "arctangent")), List.of(item("Filter-Id", "=", "x")));
        chapStores.put("main", true);
        StoreAccessHandler h = handler(chapStores, Map.of());

        assertThat(handle(h, eapRequest(identity(5, "alice"), null))).isEqualTo(AccessHandler.CHALLENGE);
        EapPacket challenge = replyEap();
        byte[] state = replyState();
        assertThat(challenge.code()).isEqualTo(EapPacket.CODE_REQUEST);
        assertThat(challenge.type()).isEqualTo(EapPacket.TYPE_MD5);
        assertThat(challenge.identifier()).isEqualTo(6);
        assertThat(state).hasSize(16);
        assertThat(h.eapConversations()).isEqualTo(1);

        byte[] answer = eapRequest(md5Response(challenge, "arctangent"), state);
        assertThat(handle(h, answer)).isEqualTo(AccessHandler.ACCEPT);
        assertThat(replyEap().code()).isEqualTo(EapPacket.CODE_SUCCESS);
        assertThat(replyEap().identifier()).isEqualTo(6);
        assertThat(reply().findAttribute(11)).as("Filter-Id").isPositive();
        assertThat(h.eapConversations()).isZero();

        assertThat(handle(h, answer)).as("a used State").isEqualTo(AccessHandler.REJECT);
        assertThat(replyEap().code()).isEqualTo(EapPacket.CODE_FAILURE);
    }

    @Test
    void eapFailures() throws Exception {
        main.user("alice", List.of(item("Cleartext-Password", ":=", "arctangent")), List.of())
                .user("plain", List.of(item("Cleartext-Password", ":=", "pw")), List.of());
        chapStores.put("main", true);
        StoreAccessHandler h = handler(chapStores, Map.of());

        handle(h, eapRequest(identity(1, "alice"), null));
        EapPacket challenge = replyEap();
        assertThat(handle(h, eapRequest(md5Response(challenge, "wrong"), replyState())))
                .isEqualTo(AccessHandler.REJECT);
        assertThat(replyEap().code()).as("EAP-Failure in every EAP Reject").isEqualTo(EapPacket.CODE_FAILURE);
        assertThat(context.reason()).as("the method's own failure").isEqualTo("EAP method failed");
        assertThat(context.method()).isEqualTo("EAP-MD5");

        assertThat(handle(h, eapRequest(identity(1, "nobody"), null))).isEqualTo(AccessHandler.REJECT);
        assertThat(replyEap().code()).isEqualTo(EapPacket.CODE_FAILURE);

        handle(h, eapRequest(identity(1, "alice"), null));
        EapPacket c2 = replyEap();
        byte[] s2 = replyState();
        EapPacket otherId =
                new EapPacket(EapPacket.CODE_RESPONSE, c2.identifier() + 1, EapPacket.TYPE_MD5, new byte[17]);
        assertThat(handle(h, eapRequest(otherId, s2)))
                .as("an answer to another request")
                .isEqualTo(AccessHandler.DROP);

        handle(h, eapRequest(identity(1, "alice"), null));
        EapPacket c3 = replyEap();
        byte[] s3 = replyState();
        now[0] += 31_000;
        assertThat(handle(h, eapRequest(md5Response(c3, "arctangent"), s3)))
                .as("expired")
                .isEqualTo(AccessHandler.REJECT);

        handle(h, eapRequest(identity(1, "alice"), null));
        EapPacket c4 = replyEap();
        EapPacket nak = new EapPacket(EapPacket.CODE_RESPONSE, c4.identifier(), EapPacket.TYPE_NAK, new byte[] {13});
        assertThat(handle(h, eapRequest(nak, replyState())))
                .as("the peer wants EAP-TLS, which is not offered")
                .isEqualTo(AccessHandler.REJECT);

        assertThat(handle(
                        h,
                        eapRequest(new EapPacket(EapPacket.CODE_RESPONSE, 1, EapPacket.TYPE_MD5, new byte[17]), null)))
                .as("not Identity, no State")
                .isEqualTo(AccessHandler.REJECT);
        byte[] broken = eapRequest(identity(1, "alice"), null);
        broken[broken.length - 1 - "alice".length() - 2] = 0x7F; // EAP length no longer matches
        assertThat(handle(h, broken)).as("malformed EAP is discarded").isEqualTo(AccessHandler.DROP);

        StoreAccessHandler noCleartext = handler();
        handle(noCleartext, eapRequest(identity(1, "plain"), null));
        EapPacket c5 = replyEap();
        assertThat(handle(noCleartext, eapRequest(md5Response(c5, "pw"), replyState())))
                .as("EAP-MD5 needs the store's chap opt-in, like CHAP")
                .isEqualTo(AccessHandler.REJECT);
    }

    @Test
    void aConversationItsDeviceAbandonsIsLoggedWithWhereItStopped(
            @org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        main.user("alice", List.of(item("Cleartext-Password", ":=", "arctangent")), List.of());
        chapStores.put("main", true);
        StoreAccessHandler h = handler(chapStores, Map.of());
        try (AuthLog log =
                AuthLog.from(io.radiusward.common.config.Config.of(Map.of("auth.log.dir", dir.toString())))) {
            context.authLog(log);
            handle(h, eapRequest(identity(1, "alice"), null, "3C-22-FB-91-0E-4A"));
            assertThat(replyEap().type())
                    .as("EAP-MD5 asked for; the device never answers")
                    .isEqualTo(EapPacket.TYPE_MD5);
            long answered = now[0];
            now[0] += 31_000; // past auth.eap.timeout
            handle(h, eapRequest(identity(1, "bob"), null)); // the next conversation's worker sweeps
            io.radiusward.testing.Await.until(
                    java.time.Duration.ofSeconds(5), "the abandoned one logged", () -> log.written() == 1);
            String line;
            try (var files = java.nio.file.Files.list(dir)) {
                line = files.flatMap(f -> {
                            try {
                                return java.nio.file.Files.readAllLines(f).stream();
                            } catch (java.io.IOException e) {
                                throw new java.io.UncheckedIOException(e);
                            }
                        })
                        .findFirst()
                        .orElseThrow();
            }
            assertThat(line)
                    .contains(
                            "\"time\":\"" + java.time.Instant.ofEpochMilli(answered) + "\"",
                            "\"user\":\"alice\"",
                            "\"station\":\"3C-22-FB-91-0E-4A\"",
                            "\"result\":\"reject\"",
                            "\"reason\":\"abandoned during EAP-MD5\"",
                            "\"method\":\"EAP-MD5\"");
            assertThat(h.metrics().eapOutcome("md5", "abandoned")).isEqualTo(1);
        }
    }

    private static java.util.List<String> lines(java.nio.file.Path dir) throws java.io.IOException {
        java.util.List<String> out = new java.util.ArrayList<>();
        if (!java.nio.file.Files.isDirectory(dir)) {
            return out;
        }
        try (var files = java.nio.file.Files.list(dir)) {
            for (java.nio.file.Path f : files.sorted().toList()) {
                out.addAll(java.nio.file.Files.readAllLines(f));
            }
        }
        return out;
    }

    @Test
    void abandonedConversationsAreSweptAtMostOnceASecondUnderTheirVirtualServer(
            @org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) throws Exception {
        main.user("alice", List.of(item("Cleartext-Password", ":=", "arctangent")), List.of());
        chapStores.put("main", true);
        StoreAccessHandler h = handler(chapStores, Map.of());
        try (AuthLog log =
                AuthLog.from(io.radiusward.common.config.Config.of(Map.of("auth.log.dir", dir.toString())))) {
            context.authLog(log);
            context.virtualServerName("lounge");
            long t0 = now[0];
            handle(h, eapRequest(identity(1, "alice"), null, "aa")); // A, expires at t0 + 30 s
            now[0] = t0 + 600;
            handle(h, eapRequest(identity(1, "alice"), null, "bb")); // B, expires at t0 + 30.6 s
            now[0] = t0 + 30_300;
            handle(h, eapRequest(identity(1, "alice"), null, "cc")); // sweeps: A only
            io.radiusward.testing.Await.until(java.time.Duration.ofSeconds(5), "A logged", () -> log.written() == 1);
            now[0] = t0 + 30_800; // B expired, but the last sweep was half a second ago
            handle(h, eapRequest(identity(1, "alice"), null, "dd"));
            Thread.sleep(200);
            assertThat(log.written()).as("at most one sweep a second").isEqualTo(1);
            now[0] = t0 + 31_300;
            handle(h, eapRequest(identity(1, "alice"), null, "ee"));
            io.radiusward.testing.Await.until(
                    java.time.Duration.ofSeconds(5), "B logged a second later", () -> log.written() == 2);
            java.util.List<String> lines = lines(dir);
            assertThat(lines.get(0)).contains("\"virtualServer\":\"lounge\"", "\"station\":\"aa\"");
            assertThat(lines.get(1)).contains("\"station\":\"bb\"");
        } finally {
            context.virtualServerName(null);
            context.authLog(null);
        }
    }

    @Test
    void aDeviceThatComesBackTooLateIsLoggedAsAbandonedToo(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir)
            throws Exception {
        main.user("alice", List.of(item("Cleartext-Password", ":=", "arctangent")), List.of());
        chapStores.put("main", true);
        StoreAccessHandler h = handler(chapStores, Map.of());
        try (AuthLog log =
                AuthLog.from(io.radiusward.common.config.Config.of(Map.of("auth.log.dir", dir.toString())))) {
            context.authLog(log);
            handle(h, eapRequest(identity(1, "alice"), null, "late"));
            EapPacket challenge = replyEap();
            byte[] state = replyState();
            now[0] += 31_000;
            assertThat(handle(h, eapRequest(md5Response(challenge, "arctangent"), state, "late")))
                    .as("expired: refused")
                    .isEqualTo(AccessHandler.REJECT);
            io.radiusward.testing.Await.until(
                    java.time.Duration.ofSeconds(5), "logged by that same round's sweep", () -> log.written() == 1);
            assertThat(lines(dir)).anySatisfy(l -> assertThat(l).contains("\"reason\":\"abandoned during EAP-MD5\""));
        } finally {
            context.authLog(null);
        }
    }

    @Test
    void withoutALogAnAbandonedConversationIsStillCountedAndRemoved() throws Exception {
        main.user("alice", List.of(item("Cleartext-Password", ":=", "arctangent")), List.of());
        chapStores.put("main", true);
        StoreAccessHandler h = handler(chapStores, Map.of());
        handle(h, eapRequest(identity(1, "alice"), null));
        assertThat(h.eapConversations()).isEqualTo(1);
        now[0] += 31_000;
        handle(h, eapRequest(identity(1, "alice"), null));
        assertThat(h.metrics().eapOutcome("md5", "abandoned")).isEqualTo(1);
        assertThat(h.eapConversations())
                .as("the expired one gone, the new one kept")
                .isEqualTo(1);
    }

    @Test
    void whereAnAbandonedConversationStoppedIsSaid() {
        EapConversations.Conversation c = new EapConversations.Conversation("nas", "anonymous@example.org");
        assertThat(EapAuthenticator.abandoned(c)).isEqualTo("abandoned before an EAP method was chosen");
        c.method = method(25, null);
        assertThat(EapAuthenticator.abandoned(c))
                .isEqualTo("abandoned in the TLS handshake (did the device trust the server certificate?)");
        c.method = method(25, "j.meyer");
        assertThat(EapAuthenticator.abandoned(c)).isEqualTo("abandoned inside the tunnel, as j.meyer");
        c.method = method(52, null);
        assertThat(EapAuthenticator.abandoned(c)).isEqualTo("abandoned during EAP-pwd");
        for (int tls : new int[] {13, 21, 25, 55}) {
            c.method = method(tls, null);
            assertThat(EapAuthenticator.abandoned(c)).as("type " + tls).startsWith("abandoned in the TLS handshake");
        }
        c.method = method(4, null);
        assertThat(EapAuthenticator.abandoned(c)).isEqualTo("abandoned during EAP-MD5");
    }

    private static EapMethod method(int type, String inner) {
        return new EapMethod() {
            @Override
            public int type() {
                return type;
            }

            @Override
            public Step start(int identifier, Credentials credentials) {
                return null;
            }

            @Override
            public Step process(int identifier, byte[] data, Credentials credentials) {
                return null;
            }

            @Override
            public String innerIdentity() {
                return inner;
            }
        };
    }

    @Test
    void eapRoundsAndConversationsAreBounded() throws Exception {
        main.user("alice", List.of(item("Cleartext-Password", ":=", "arctangent")), List.of());
        chapStores.put("main", true);
        eapConfig = EapConfig.basic(List.of("md5"), EapConfig.DEFAULT.timeout(), 1, 1, null);
        StoreAccessHandler h = handler(chapStores, Map.of());
        assertThat(handle(h, eapRequest(identity(1, "alice"), null))).isEqualTo(AccessHandler.CHALLENGE);
        EapPacket challenge = replyEap();
        byte[] state = replyState();
        assertThat(handle(h, eapRequest(identity(1, "alice"), null)))
                .as("auth.eap.conversations = 1, and it is taken")
                .isEqualTo(AccessHandler.DROP);
        assertThat(handle(h, eapRequest(md5Response(challenge, "arctangent"), state)))
                .as("auth.eap.rounds = 1: the answer is a second round")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(h.metrics().eapOutcome("md5", "too_many_rounds")).isEqualTo(1);
    }

    @Test
    void anEapMethodThatCannotStartIsARejectNotACrash() {
        // EapConfig.from refuses PEAP without auth.eap.tls.certificate; made directly, the check is bypassed
        main.user("alice", List.of(item("Cleartext-Password", ":=", "arctangent")), List.of());
        eapConfig = EapConfig.basic(List.of("peap"), EapConfig.DEFAULT.timeout(), 10, 50, null);
        StoreAccessHandler h = handler();
        assertThat(handle(h, eapRequest(identity(1, "alice"), null))).isEqualTo(AccessHandler.REJECT);
        assertThat(replyEap().code()).isEqualTo(EapPacket.CODE_FAILURE);
        assertThat(h.eapConversations()).isZero();
    }

    @Test
    void eapWithoutACredentialToCheckAndEapThatIsNotUnderstood() throws Exception {
        main.user("guest", List.of(item("Auth-Type", ":=", "Accept")), List.of())
                .user("alice", List.of(item("Cleartext-Password", ":=", "arctangent")), List.of());
        chapStores.put("main", true);
        StoreAccessHandler h = handler(chapStores, Map.of());
        assertThat(handle(h, eapRequest(identity(3, "guest"), null)))
                .as("Auth-Type := Accept: EAP-Success right away")
                .isEqualTo(AccessHandler.ACCEPT);
        assertThat(replyEap().code()).isEqualTo(EapPacket.CODE_SUCCESS);
        assertThat(handle(h, eapRequest(identity(1, " \0 "), null)))
                .as("an empty identity")
                .isEqualTo(AccessHandler.REJECT);

        handle(h, eapRequest(identity(1, "alice"), null));
        EapPacket challenge = replyEap();
        EapPacket otherType =
                new EapPacket(EapPacket.CODE_RESPONSE, challenge.identifier(), EapTls.TYPE, new byte[] {0});
        assertThat(handle(h, eapRequest(otherType, replyState())))
                .as("a response of another method than the one running")
                .isEqualTo(AccessHandler.REJECT);
    }

    @Test
    void simSubscribersNeedUsableKeys() {
        main.user("001010000000001", List.of(), List.of())
                .user(
                        "001010000000002",
                        List.of(item("SIM-Ki", ":=", "0x1234"), item("SIM-OPc", ":=", "zz")),
                        List.of())
                .user(
                        "001010000000003",
                        List.of(
                                item("SIM-Ki", ":=", "465b5ce8b199b49faa5f0a2ee238a6bc"),
                                item("SIM-OPc", ":=", "cd63cb71954a9f4e48a5994e37a02baf")),
                        List.of());
        StoreAccessHandler h = handler();
        byte[] request = AccessRequestBuilder.userOnly("x");
        context.reset(
                new UnsafeBuffer(request),
                0,
                request.length,
                AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.OFF)
                        .clients()
                        .iterator()
                        .next());
        AuthRequest auth = new StoreAccessHandler.WorkerCache().request.begin(context, AccessPolicies.NONE);
        EapAuthenticator eap = h.eap();
        assertThat(eap.simSubscriber(auth, "001010000000003").code()).isEqualTo(AccessHandler.ACCEPT);
        assertThat(eap.simSubscriber(auth, "001010000000001").code())
                .as("no keys")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(eap.simSubscriber(auth, "001010000000002").code())
                .as("keys that are not hex of the right length")
                .isEqualTo(AccessHandler.REJECT);
        assertThat(eap.simSubscriber(auth, "001010000000009").code()).isEqualTo(AccessHandler.REJECT);
        main.down = true;
        assertThat(eap.simSubscriber(
                                new StoreAccessHandler.WorkerCache().request.begin(context, AccessPolicies.NONE),
                                "001010000000003")
                        .code())
                .as("a store that is down")
                .isEqualTo(AccessHandler.DROP);
    }
}

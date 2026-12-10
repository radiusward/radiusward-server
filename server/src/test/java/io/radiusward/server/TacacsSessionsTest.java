/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/** The authentication sessions of a TACACS+ connection. */
class TacacsSessionsTest {

    @Test
    void sessionsStartWaitAndEnd() {
        TacacsSessions sessions = new TacacsSessions(2);
        assertThat(sessions.capacity()).isEqualTo(2);
        int a = sessions.start(100, io.radiusward.tacacs.codec.Tacacs.TYPE_AUTHENTICATION, 1, 15, true, 5);
        int b = sessions.start(200, io.radiusward.tacacs.codec.Tacacs.TYPE_AUTHENTICATION, 0, 1, false, 6);
        assertThat(sessions.start(300, io.radiusward.tacacs.codec.Tacacs.TYPE_AUTHENTICATION, 0, 1, false, 7))
                .as("full")
                .isEqualTo(-1);
        assertThat(sessions.open()).isEqualTo(2);
        assertThat(sessions.find(100)).isEqualTo(a);
        assertThat(sessions.find(200)).isEqualTo(b);
        assertThat(sessions.find(300)).isEqualTo(-1);
        assertThat(sessions.minorVersion(a)).isEqualTo(1);
        assertThat(sessions.type(a)).isEqualTo(io.radiusward.tacacs.codec.Tacacs.TYPE_AUTHENTICATION);
        assertThat(sessions.privilegeLevel(a)).isEqualTo(15);
        assertThat(sessions.enable(a)).isTrue();
        assertThat(sessions.enable(b)).isFalse();
        assertThat(sessions.since(b)).isEqualTo(6);

        sessions.waitFor(a, TacacsSessions.AWAIT_PASS, 2, 50);
        assertThat(sessions.state(a)).isEqualTo(TacacsSessions.AWAIT_PASS);
        assertThat(sessions.sequence(a)).isEqualTo(2);
        assertThat(sessions.since(a)).isEqualTo(50);

        int generation = sessions.generation(a);
        sessions.end(a);
        sessions.end(a); // once only
        assertThat(sessions.open()).isEqualTo(1);
        assertThat(sessions.find(100)).isEqualTo(-1);
        assertThat(sessions.state(a)).isEqualTo(TacacsSessions.FREE);
        assertThat(sessions.generation(a)).as("the slot's next session").isEqualTo(generation + 1);
        assertThat(sessions.start(300, io.radiusward.tacacs.codec.Tacacs.TYPE_AUTHENTICATION, 0, 1, false, 8))
                .isEqualTo(a);
        assertThat(sessions.userLength[a])
                .as("nothing left of the last session")
                .isZero();
    }

    @Test
    void generationsWrapAtEightBits() {
        TacacsSessions sessions = new TacacsSessions(1);
        for (int i = 0; i < 256; i++) {
            sessions.end(sessions.start(i, io.radiusward.tacacs.codec.Tacacs.TYPE_AUTHENTICATION, 0, 0, false, 0));
        }
        assertThat(sessions.generation(0)).isZero();
    }

    @Test
    void fieldsAreCopiedFromTheStart() {
        TacacsSessions sessions = new TacacsSessions(1);
        int s = sessions.start(1, io.radiusward.tacacs.codec.Tacacs.TYPE_AUTHENTICATION, 0, 1, false, 0);
        UnsafeBuffer start = new UnsafeBuffer("..alice..".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        sessions.userLength[s] = TacacsSessions.copy(start, 2, 5, sessions.user[s]);
        assertThat(new String(sessions.user[s], 0, sessions.userLength[s], java.nio.charset.StandardCharsets.US_ASCII))
                .isEqualTo("alice");
    }
}

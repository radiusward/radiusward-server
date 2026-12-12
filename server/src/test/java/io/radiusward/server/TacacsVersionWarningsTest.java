/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** The warning about logins with the wrong minor version: at once, then at most once a minute per device. */
class TacacsVersionWarningsTest {

    private static final long SECOND = 1_000_000_000L;

    @Test
    void theFirstAtOnceThenOncePerIntervalWithTheCount() {
        TacacsVersionWarnings w = new TacacsVersionWarnings(2);
        long t = -5 * SECOND; // nanoTime may be negative
        assertThat(w.refused(0, t)).as("the first: at once").isEqualTo(1);
        assertThat(w.refused(0, t + SECOND)).isZero();
        assertThat(w.refused(0, t + 30 * SECOND)).isZero();
        assertThat(w.refused(1, t + 30 * SECOND))
                .as("another device: its own first")
                .isEqualTo(1);
        assertThat(w.refused(0, t + 59 * SECOND)).isZero();
        assertThat(w.refused(0, t + 60 * SECOND))
                .as("a minute after: the four since the last warning")
                .isEqualTo(4);
        assertThat(w.refused(0, t + 61 * SECOND)).isZero();
        assertThat(w.refused(0, t + 3600 * SECOND)).as("an hour later: two").isEqualTo(2);
    }

    @Test
    void loginTypesByTheirRfcNames() {
        assertThat(TacacsLogins.loginName(io.radiusward.tacacs.codec.Tacacs.AUTHEN_TYPE_PAP))
                .isEqualTo("PAP");
        assertThat(TacacsLogins.loginName(io.radiusward.tacacs.codec.Tacacs.AUTHEN_TYPE_CHAP))
                .isEqualTo("CHAP");
        assertThat(TacacsLogins.loginName(io.radiusward.tacacs.codec.Tacacs.AUTHEN_TYPE_MSCHAP))
                .isEqualTo("MS-CHAP");
        assertThat(TacacsLogins.loginName(io.radiusward.tacacs.codec.Tacacs.AUTHEN_TYPE_MSCHAPV2))
                .isEqualTo("MS-CHAPv2");
        assertThat(TacacsLogins.loginName(io.radiusward.tacacs.codec.Tacacs.AUTHEN_TYPE_ASCII))
                .isEqualTo("ASCII");
        assertThat(TacacsLogins.loginName(0x7f)).isEqualTo("unknown type");
    }

    @Test
    void noDevicesStillHasRoom() {
        assertThat(new TacacsVersionWarnings(0).refused(0, 0)).isEqualTo(1);
    }
}

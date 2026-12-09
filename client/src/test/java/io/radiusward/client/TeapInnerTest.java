/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.client;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.eap.TeapTlv;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class TeapInnerTest {

    @Test
    void aTlvCutOffByTheServerIsRefusedRatherThanPaddedWithZeros() {
        TeapInner inner = new TeapInner(EapLogin.teap("alice", "secret"), () -> null);
        byte[] result = TeapTlv.encode(TeapTlv.MANDATORY | TeapTlv.RESULT, new byte[] {0, TeapTlv.SUCCESS});
        assertThatThrownBy(() -> inner.apply(Arrays.copyOf(result, result.length - 1)))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("cut off");
    }

    @Test
    void aFailureResultIsAnsweredWithFailure() {
        TeapInner inner = new TeapInner(EapLogin.teap("alice", "secret"), () -> null);
        byte[] failure = TeapTlv.encode(TeapTlv.MANDATORY | TeapTlv.RESULT, new byte[] {0, TeapTlv.FAILURE});
        assertThat(inner.apply(failure))
                .isEqualTo(TeapTlv.encode(TeapTlv.MANDATORY | TeapTlv.RESULT, new byte[] {0, TeapTlv.FAILURE}));
    }
}

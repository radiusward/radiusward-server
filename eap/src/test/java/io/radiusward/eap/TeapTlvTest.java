/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.eap;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class TeapTlvTest {

    @Test
    void aTlvIsItsTypeWithTheMandatoryBitItsLengthAndItsValue() {
        byte[] tlv = TeapTlv.encode(TeapTlv.MANDATORY | TeapTlv.RESULT, new byte[] {0, TeapTlv.SUCCESS});
        assertThat(tlv).containsExactly(0x80, TeapTlv.RESULT, 0, 2, 0, TeapTlv.SUCCESS);
        assertThat(TeapTlv.encode(TeapTlv.AUTHORITY_ID, new byte[300])).startsWith(0, 1, 1, 44);
        assertThat(TeapTlv.MSK_MAC_AT + TeapKeys.MAC_LENGTH).isEqualTo(TeapTlv.BINDING_LENGTH);
    }

    @Test
    void parseReadsEveryTlvAndRefusesOneThatIsCutOff() {
        byte[] result = TeapTlv.encode(TeapTlv.MANDATORY | TeapTlv.RESULT, new byte[] {0, TeapTlv.SUCCESS});
        byte[] nak = TeapTlv.encode(TeapTlv.NAK, new byte[] {1, 2, 3});
        byte[] both = new byte[result.length + nak.length];
        System.arraycopy(result, 0, both, 0, result.length);
        System.arraycopy(nak, 0, both, result.length, nak.length);

        java.util.List<TeapTlv.Tlv> tlvs = TeapTlv.parse(both);
        assertThat(tlvs).hasSize(2);
        assertThat(tlvs.get(0).type()).isEqualTo(TeapTlv.RESULT);
        assertThat(tlvs.get(0).mandatory()).isTrue();
        assertThat(tlvs.get(0).value()).containsExactly(0, TeapTlv.SUCCESS);
        assertThat(tlvs.get(0).whole()).isEqualTo(result);
        assertThat(tlvs.get(1).mandatory()).isFalse();
        assertThat(tlvs.get(1).value()).containsExactly(1, 2, 3);
        assertThat(TeapTlv.parse(new byte[0])).isEmpty();

        assertThat(TeapTlv.parse(java.util.Arrays.copyOf(both, both.length - 1)))
                .as("a value one byte short: refused, not padded with zeros")
                .isNull();
        assertThat(TeapTlv.parse(java.util.Arrays.copyOf(both, result.length + 2)))
                .as("half a header")
                .isNull();
    }

    @Test
    void twoTlvsWithTheSameBytesAreEqual() {
        byte[] nak = TeapTlv.encode(TeapTlv.MANDATORY | TeapTlv.NAK, new byte[] {1, 2});
        TeapTlv.Tlv a = TeapTlv.parse(nak).get(0);
        TeapTlv.Tlv b = TeapTlv.parse(nak.clone()).get(0);
        assertThat(a).isEqualTo(b).hasSameHashCodeAs(b);
        assertThat(a)
                .isNotEqualTo(TeapTlv.parse(TeapTlv.encode(TeapTlv.NAK, new byte[] {1, 2}))
                        .get(0));
        assertThat(a.toString()).isEqualTo("Tlv[type=4, mandatory, 2 bytes]");
    }
}

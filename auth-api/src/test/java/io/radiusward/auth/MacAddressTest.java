/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class MacAddressTest {

    @Test
    void aMacAddressInAnyNotationIsToldAndWrittenInTheStoresOwn() {
        assertThat(MacAddress.hex(" AA:BB:CC:DD:EE:01 ")).isEqualTo("aabbccddee01");
        assertThat(MacAddress.hex("aa-bb-cc-dd-ee-01")).isEqualTo("aabbccddee01");
        assertThat(MacAddress.hex("AABB.CCDD.EE01")).isEqualTo("aabbccddee01");
        assertThat(MacAddress.hex("aabbccddee01")).isEqualTo("aabbccddee01");
        assertThat(MacAddress.hex("printer-2f")).isNull();
        assertThat(MacAddress.hex("aabbccddee0")).as("11 digits").isNull();
        assertThat(MacAddress.hex("aabb.ccdd.ee01.")).isNull();
        assertThat(MacAddress.hex(null)).isNull();
        assertThat(MacAddress.is("00:1b:a9:44:20:7f")).isTrue();
        assertThat(MacAddress.is("j.meyer")).isFalse();

        assertThat(MacAddress.format("aa:bb:cc:dd:ee:01", "AA-BB-CC-DD-EE-FF")).isEqualTo("AA-BB-CC-DD-EE-01");
        assertThat(MacAddress.format("AABBCCDDEE01", "aabb.ccdd.eeff")).isEqualTo("aabb.ccdd.ee01");
        assertThat(MacAddress.format("AA-BB-CC-DD-EE-01", "aabbccddeeff")).isEqualTo("aabbccddee01");
        assertThat(MacAddress.format("aabbccddee01", "AA:BB:CC:DD:EE:FF")).isEqualTo("AA:BB:CC:DD:EE:01");
        assertThat(MacAddress.format("printer-2f", "aa:bb:cc:dd:ee:ff"))
                .as("a name that is no MAC address stays as it is")
                .isEqualTo("printer-2f");
        for (String format : MacAddress.FORMATS) {
            assertThat(MacAddress.hex(MacAddress.format("aabbccddee01", format)))
                    .as("%s reads back", format)
                    .isEqualTo("aabbccddee01");
        }
    }

    @Test
    void aRowIsAPasswordByItsName() {
        assertThat(new AttributeItem("NT-Password", ":=", "x").isPassword()).isTrue();
        assertThat(new AttributeItem("cleartext-password", ":=", "x").isPassword())
                .isTrue();
        assertThat(new AttributeItem("Password", ":=", "x").isPassword())
                .as("no -Password")
                .isFalse();
        assertThat(new AttributeItem("Auth-Type", ":=", "Accept").isPassword()).isFalse();
        assertThat(new AttributeItem("Pw", ":=", "x").isPassword())
                .as("shorter than the suffix")
                .isFalse();
    }
}

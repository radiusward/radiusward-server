/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class OptionsTest {

    @Test
    void aNumberThatIsNoneNamesItsOption() {
        Options o = Options.parse(new String[] {"load", "--rate", "500", "--sessions", "many"});
        assertThat(o.integer("rate", 1000)).isEqualTo(500);
        assertThat(o.integer("nas", 10)).as("not given").isEqualTo(10);
        assertThatThrownBy(() -> o.integer("sessions", 1000))
                .isInstanceOf(UsageException.class)
                .hasMessage("--sessions must be a number");
    }

    @Test
    void anAddressWithOrWithoutItsPort() {
        assertThat(Options.address("127.0.0.1:1813", 2083).getPort()).isEqualTo(1813);
        assertThat(Options.address("127.0.0.1", 2083).getPort()).isEqualTo(2083);
        assertThatThrownBy(() -> Options.address("127.0.0.1:x", 1813))
                .isInstanceOf(UsageException.class)
                .hasMessage("invalid server 127.0.0.1:x");
    }

    @Test
    void aPathIsReadOnlyWhenGiven() {
        Options o = Options.parse(new String[] {"tacacs", "login", "--tls-ca", "ca.pem"});
        assertThat(o.path("tls-ca")).isEqualTo(java.nio.file.Path.of("ca.pem"));
        assertThat(o.path("tls-cert")).isNull();
    }
}

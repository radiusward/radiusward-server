/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.config.Config;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** ADR 0074: one table of who each virtual server index is, published whole by a reload. */
class VirtualServerDirectoryTest {

    private static VirtualServers servers(VirtualServers previous, String... names) {
        Map<String, String> settings = new java.util.HashMap<>();
        int port = 21813;
        for (String n : names) {
            settings.put("virtual-server." + n + ".accounting.port", Integer.toString(port++));
        }
        return VirtualServers.from(Config.of(settings), "0.0.0.0", 1813, -1, previous);
    }

    private static String bytes(VirtualServerDirectory.Entry e) {
        byte[] b = new byte[e.nameBytes().capacity()];
        e.nameBytes().getBytes(0, b);
        return new String(b, StandardCharsets.US_ASCII);
    }

    @Test
    void everyIndexHasItsNameItsBytesAndItsSaltDefaultsAsBeforeVirtualServers() {
        VirtualServerDirectory directory = new VirtualServerDirectory(servers(null, "harbour"));
        VirtualServerDirectory.Table t = directory.table();
        VirtualServerDirectory.Entry def = t.entry(0);
        assertThat(def.name()).isEqualTo("default");
        assertThat(bytes(def)).as("commands leave default's name out").isEmpty();
        assertThat(def.salt())
                .as("default's user keys as before virtual servers")
                .isZero();
        VirtualServerDirectory.Entry harbour = t.entry(1);
        assertThat(harbour.name()).isEqualTo("harbour");
        assertThat(bytes(harbour)).isEqualTo("harbour");
        assertThat(harbour.salt()).isEqualTo(UserKeys.salt("harbour")).isNotZero();
        assertThat(harbour.removed()).isFalse();
        assertThat(t.entry(77)).as("an index never given: default's").isSameAs(def);
        assertThat(t.entry(-1)).isSameAs(def);
    }

    @Test
    void aReloadPublishesOneNewTableInWhichARemovedIndexKeepsItsIdentity() {
        VirtualServers start = servers(null, "harbour");
        VirtualServerDirectory directory = new VirtualServerDirectory(start);
        VirtualServerDirectory.Table before = directory.table();

        VirtualServers next = servers(start, "marina");
        directory.publish(next);
        VirtualServerDirectory.Table after = directory.table();
        assertThat(after)
                .as("a new table: readers holding the old one finish with it")
                .isNotSameAs(before);
        assertThat(after.servers()).isSameAs(next);
        VirtualServerDirectory.Entry harbour = after.entry(1);
        assertThat(harbour.removed()).isTrue();
        assertThat(harbour.name())
                .as("a request on its way stays harbour's, never default's")
                .isEqualTo("harbour");
        assertThat(harbour.salt()).isEqualTo(UserKeys.salt("harbour"));
        assertThat(after.entry(2).name()).isEqualTo("marina");
        assertThat(before.entry(2).name()).as("the old table is unchanged").isEqualTo("default");

        directory.publish(servers(next, "marina")); // unchanged: the same identity, the same bytes
        assertThat(directory.table().entry(2).nameBytes())
                .isSameAs(after.entry(2).nameBytes());
        assertThat(directory.table().entry(1).removed()).isTrue();
    }
}

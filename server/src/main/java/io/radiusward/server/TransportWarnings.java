/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.Config;
import java.util.ArrayList;
import java.util.List;

/**
 * A transport switched on with no NAS entry that may use it yet: RadSec, RADIUS over TCP, DTLS, TACACS+. The server
 * starts anyway: its listeners open, and NAS entries added later (a reload, the configuration database, ADR 0075) are
 * let in as they come. Until then nothing can connect, which an operator should hear about.
 */
final class TransportWarnings {

    private TransportWarnings() {}

    /** What is switched on with no NAS entry for it, one sentence each; empty when every one has its entries. */
    static List<String> of(Config config) {
        List<String> out = new ArrayList<>();
        if (config.bool("radsec.enabled", false)
                && config.namesWhere("nas", "radsec").isEmpty()) {
            out.add(sentence("radsec.enabled", "RadSec", "nas.<name>.radsec = true"));
        }
        if (config.bool("radius.tcp.enabled", false)
                && config.namesWhere("nas", "tcp").isEmpty()) {
            out.add(sentence("radius.tcp.enabled", "RADIUS over TCP", "nas.<name>.tcp = true"));
        }
        if (config.bool("radsec.dtls.enabled", false)
                && config.namesWhere("nas", "dtls").isEmpty()) {
            out.add(sentence("radsec.dtls.enabled", "DTLS", "nas.<name>.dtls = true"));
        }
        if (config.bool("tacacs.enabled", false) && TacacsConfig.devices(config).isEmpty()) {
            out.add(sentence(
                    "tacacs.enabled", "TACACS+", "nas.<name>.tacacs = true for TLS, nas.<name>.tacacs.key for plain"));
        }
        return out;
    }

    private static String sentence(String key, String what, String how) {
        return key + ": no NAS entry may use " + what + " yet (" + how + "); it is on, but nothing can connect until"
                + " one does";
    }
}

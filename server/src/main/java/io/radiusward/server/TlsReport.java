/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.management.JsonWriter;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.function.Function;

/**
 * What a RADIUS server loaded for each TLS context it serves (ADR 0076, C3), as JSON: the chain it presents, the CAs
 * it trusts, revocation, when it loaded them and why a change did not load. The same for files the operator places and
 * certificates of the configuration database; written to the database by each server, so any server's API answers for
 * all of them.
 */
final class TlsReport {

    private TlsReport() {}

    /**
     * Every context of {@code inUse}, by use, as one JSON object each.
     *
     * @param stored the stored certificate a file is, {@code db:<name>}; {@code null} for a file of the operator's
     */
    static SortedMap<String, String> of(Map<String, TlsCredentials> inUse, Function<Path, String> stored) {
        SortedMap<String, String> out = new TreeMap<>();
        inUse.forEach((use, c) -> out.put(use, json(use, c, stored)));
        return out;
    }

    static String json(String use, TlsCredentials c, Function<Path, String> stored) {
        int colon = use.indexOf(':');
        TlsCredentials.Loaded loaded = c.loaded();
        JsonWriter json = new JsonWriter()
                .field("use", use)
                .field("family", colon < 0 ? use : use.substring(0, colon))
                .field("virtualServer", colon < 0 ? VirtualServers.DEFAULT : use.substring(colon + 1))
                .field("certificate", source(c.chainFile(), stored));
        if (!source(c.chainFile(), stored).startsWith(StoredCertificateFiles.PREFIX)) {
            // where its key is, never the key: so a console can name the same files elsewhere (default's EAP)
            json.field("key", c.keyFile().toString());
        }
        if (c.caFile() != null) {
            json.field("ca", source(c.caFile(), stored));
        }
        json.field("revocation", c.revocation().name().toLowerCase(java.util.Locale.ROOT))
                .field("softFail", c.softFail());
        if (c.ocspResponder() != null) {
            json.field("ocspUrl", c.ocspResponder().toString());
        }
        if (loaded.crlNextUpdate() != null) {
            json.field("crlNextUpdate", loaded.crlNextUpdate().toString());
        }
        if (loaded.at() != null) {
            json.field("loadedAt", loaded.at().toString());
        }
        json.field("reloads", c.reloads()).field("reloadFailures", c.reloadFailures());
        if (c.lastError() != null) {
            json.field("lastError", c.lastError())
                    .field("lastErrorAt", c.lastErrorAt().toString());
        }
        details(json, "chain", loaded.chain());
        details(json, "trusted", loaded.trusted());
        return json.finish();
    }

    /** Where a file comes from: {@code db:<name>} for a stored certificate's, otherwise its path. */
    private static String source(Path file, Function<Path, String> stored) {
        String name = stored == null ? null : stored.apply(file);
        return name != null ? StoredCertificateFiles.PREFIX + name : file.toString();
    }

    /** {@code certificates} as an array {@code name} of what each is. */
    static void details(JsonWriter json, String name, List<CertificateCheck.Details> certificates) {
        json.array(name);
        for (CertificateCheck.Details d : certificates) {
            json.object()
                    .field("subject", d.subject())
                    .field("issuer", d.issuer())
                    .field("keyType", d.keyType())
                    .field("keyBits", d.keyBits())
                    .field("ca", d.ca())
                    .field("serial", d.serial())
                    .field("sha256", d.sha256())
                    .field("notBefore", d.notBefore().toString())
                    .field("notAfter", d.notAfter().toString());
            json.array("names");
            d.names().forEach(json::value);
            json.end();
            json.array("uses");
            d.uses().forEach(json::value);
            json.end();
            json.end();
        }
        json.end();
    }
}

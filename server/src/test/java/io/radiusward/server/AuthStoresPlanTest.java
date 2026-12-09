/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** What the identity stores' settings ask for, read and cross-checked before a plug-in loads or a store opens. */
class AuthStoresPlanTest {

    private static Map<String, String> settings() {
        return new HashMap<>(Map.of(
                "auth.stores", "local, corp",
                "auth.store.local.type", "file",
                "auth.store.local.path", "/etc/radiusward/users",
                "auth.store.local.chap", "yes",
                "auth.store.corp.type", "ldap",
                "auth.store.corp.verifier", "ad",
                "auth.verifiers", "ad",
                "auth.verifier.ad.type", "netlogon",
                "nas.edge.address", "10.0.0.1",
                "nas.edge.auth.stores", "corp"));
    }

    @Test
    void theStoresVerifiersAndNasChoicesAreReadInOrder() {
        AuthStores.Plan plan = AuthStores.plan(Config.of(settings()));
        assertThat(plan.stores().keySet()).containsExactly("local", "corp");
        AuthStores.Plan.Store local = plan.stores().get("local");
        assertThat(local.type()).isEqualTo("file");
        assertThat(local.settings()).containsEntry("path", "/etc/radiusward/users");
        assertThat(local.chap()).isTrue();
        assertThat(local.mschap()).isFalse();
        assertThat(local.verifier()).isNull();
        assertThat(plan.stores().get("corp").verifier()).isEqualTo("ad");
        assertThat(plan.verifiers().get("ad").type()).isEqualTo("netlogon");
        assertThat(plan.perNas()).containsOnlyKeys("edge");
        assertThat(plan.perNas().get("edge")).containsExactly("corp");
    }

    @Test
    void aReferenceToNothingIsAConfigErrorBeforeAnythingOpens() {
        Map<String, String> unknownStore = settings();
        unknownStore.put("nas.edge.auth.stores", "corp, archive");
        assertThatThrownBy(() -> AuthStores.plan(Config.of(unknownStore)))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("nas.edge.auth.stores: unknown store archive");

        Map<String, String> unknownVerifier = settings();
        unknownVerifier.put("auth.store.corp.verifier", "kerberos");
        assertThatThrownBy(() -> AuthStores.plan(Config.of(unknownVerifier)))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("auth.store.corp.verifier: unknown verifier kerberos");

        assertThatThrownBy(() -> AuthStores.plan(Config.of(Map.of())))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("auth.stores");
    }
}

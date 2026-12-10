/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ShippedConfigTest {

    @TempDir
    Path dir;

    @Test
    void theRepositoryIsFoundAboveAModule() {
        assertThat(ShippedConfig.root().resolve("deploy/compose/compose.yaml")).exists();
    }

    @Test
    void containerPathsMoveIntoTheTestsDirectory() throws Exception {
        Path etc = ShippedConfig.copy("deploy/compose/config", dir.resolve("etc"));
        assertThat(Files.readString(etc.resolve("server.properties")))
                .contains("auth.store.demo.path=" + etc + "/users")
                .doesNotContain("/etc/radiusward/");
        assertThat(etc.resolve("users")).exists();
    }

    @Test
    void composeGivesItsServicesTheirEnvironmentWithDefaults() {
        Map<String, String> env = ShippedConfig.composeEnv(dir, "compose.yaml", "compose.eap.yaml");
        assertThat(env)
                .containsEntry("RADIUSWARD_PROFILE", "small") // ${RADIUSWARD_PROFILE:-small}
                .containsEntry("NAS_SECRET", "testing123") // a variable the configuration names
                .containsEntry("RADIUSWARD_AUTH_EAP_METHODS", "peap, ttls, tls, teap") // quoted, with spaces
                .containsEntry("RADIUSWARD_AUTH_EAP_TLS_CA", dir + "/eap/ca.pem") // moved into the directory
                .containsKey("RADIUSWARD_CLUSTER_NODE_ID") // in a flow mapping {<<: *node-env, ...}
                .doesNotContainKeys("RADIUSWARD_IMAGE", "RADIUSWARD_PLUGINS");
    }
}

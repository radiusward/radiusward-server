/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package com.example.nas;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.client.TacacsClient;
import io.radiusward.embedded.EmbeddedRadiusward;
import io.radiusward.junit.Radiusward;
import io.radiusward.tacacs.codec.Tacacs;
import java.io.IOException;
import org.junit.jupiter.api.Test;

/** A switch's administration through TACACS+, with the published artifacts only: login, commands, accounting. */
@Radiusward(users = "alice:arctangent", tacacsRules = {"alice priv-lvl=15 commands=all"})
class TacacsTest {

    @Test
    void aliceLogsInRunsACommandAndIsAccounted(EmbeddedRadiusward radius, TacacsClient device) throws IOException {
        assertThat(device.pap("alice", "arctangent").passed()).isTrue();
        assertThat(device.authorize("alice", "service=shell", "cmd=show", "cmd-arg=version").passed())
                .isTrue();
        assertThat(device.account(Tacacs.ACCT_FLAG_START, "alice", "task_id=1", "service=shell").passed())
                .isTrue();
        assertThat(radius.awaitTacacsAccounting(1).getFirst().user()).isEqualTo("alice");
    }
}

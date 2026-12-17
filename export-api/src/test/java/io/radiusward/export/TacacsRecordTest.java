/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** A TACACS+ accounting record as exported (ADR 0070): its type, arguments and JSON. */
class TacacsRecordTest {

    private static TacacsRecord record(int flags, String user, String... arguments) {
        return new TacacsRecord(new UUID(1, 2), 64, 0, 1001, 1, flags, user, "", "", 1, 6, 1, 1, List.of(arguments));
    }

    @Test
    void theTypeFollowsTheFlags() {
        assertThat(record(TacacsRecord.START, "a").type()).isEqualTo("start");
        assertThat(record(TacacsRecord.STOP, "a").type()).isEqualTo("stop");
        assertThat(record(TacacsRecord.WATCHDOG, "a").type()).isEqualTo("watchdog");
        assertThat(record(TacacsRecord.START | TacacsRecord.WATCHDOG, "a").type())
                .isEqualTo("update");
        assertThat(record(0, "a").type()).isEqualTo("unknown");
        assertThat(record(TacacsRecord.STOP, "a").isStop()).isTrue();
        assertThat(record(TacacsRecord.STOP, "a").isStart()).isFalse();
    }

    @Test
    void argumentsAreFoundByName() {
        TacacsRecord r = record(TacacsRecord.STOP, "a", "task_id=7", "taskid=x", "timezone*UTC", "cmd=");
        assertThat(r.argument("task_id")).isEqualTo("7");
        assertThat(r.argument("timezone")).as("optional").isEqualTo("UTC");
        assertThat(r.argument("cmd")).isEmpty();
        assertThat(r.argument("task")).as("a prefix is not a name").isNull();
        assertThat(r.argument("elapsed_time")).isNull();
    }

    @Test
    void theJsonEscapesWhatTheDeviceSent() {
        String json = ExportJson.tacacs(record(TacacsRecord.START, "", "cmd=echo \"hi\"\\n"));
        assertThat(json)
                .contains("\"user\":null")
                .contains("\"task_id\":null")
                .contains("\"arguments\":[\"cmd=echo \\\"hi\\\"\\\\n\"]");
        StringBuilder out = new StringBuilder();
        assertThat(json).startsWith("{\"type\":\"tacacs\",").endsWith("]}");
        assertThat(out).isEmpty();
    }

    @Test
    void aBatchBuiltTheOldWayHasNoTacacsRecords() {
        Batch batch = new Batch("s", 1, 0, 64, 0, List.of(), List.of());
        assertThat(batch.tacacs()).isEmpty();
        assertThat(new Batch("s", 1, 0, 64, 0, List.of(), List.of(), null).tacacs())
                .isEmpty();
    }

    @Test
    void theJsonNamesAVirtualServerOtherThanDefault() {
        TacacsRecord harbour = new TacacsRecord(
                new java.util.UUID(1, 2),
                64,
                0,
                1001,
                1,
                TacacsRecord.START,
                "eve",
                "",
                "",
                15,
                6,
                1,
                1,
                List.of("task_id=1"),
                "harbour");
        assertThat(ExportJson.tacacs(harbour)).contains("\"server_id\":1,\"virtual_server\":\"harbour\",");
        TacacsRecord before = new TacacsRecord(
                new java.util.UUID(1, 3),
                64,
                0,
                1001,
                1,
                TacacsRecord.START,
                "eve",
                "",
                "",
                15,
                6,
                1,
                1,
                List.of("task_id=1"));
        assertThat(before.virtualServer())
                .as("from before virtual servers named theirs")
                .isEqualTo("default");
        assertThat(ExportJson.tacacs(before)).doesNotContain("virtual_server");
    }
}

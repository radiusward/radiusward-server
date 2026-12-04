/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.codec.RadiusPacketEncoder;
import io.radiusward.radius.dictionary.DictionaryLoader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.Test;

/** The JSON records are a format consumers parse (files, Kafka): these tests pin it field by field. */
class ExportJsonTest {

    private static final Attributes ATTRIBUTES = new Attributes(DictionaryLoader.loadBundled());
    private static final UUID EVENT = new UUID(1, 1);
    private static final UUID SESSION = new UUID(2, 2);

    private static byte[] section() {
        UnsafeBuffer buffer = new UnsafeBuffer(new byte[RadiusPacket.MAX_LENGTH]);
        RadiusPacketEncoder encoder = new RadiusPacketEncoder().wrap(buffer, 0);
        encoder.header(RadiusCode.ACCOUNTING_REQUEST, 1);
        encoder.attribute(40, new byte[] {0, 0, 0, 3}); // Acct-Status-Type = Interim-Update
        encoder.attribute(1, "alice".getBytes(StandardCharsets.US_ASCII));
        encoder.attribute(8, new byte[] {100, 64, 0, 10}); // Framed-IP-Address
        encoder.attribute(61, new byte[] {0, 0, 0, 5}); // NAS-Port-Type = Virtual
        int length = encoder.finish();
        return Arrays.copyOfRange(buffer.byteArray(), RadiusPacket.HEADER_LENGTH, length);
    }

    @Test
    void anEventWithEveryField() {
        ExportEvent e = new ExportEvent(
                EVENT,
                4096,
                1_767_225_600_000L,
                3,
                1,
                SESSION,
                "s-1",
                3,
                ExportEvent.EventOutcome.APPLIED,
                600L,
                1_767_225_599L,
                1000,
                2000,
                section(),
                "aa:bb:cc:dd:ee:ff");
        assertThat(ExportJson.event(e, ATTRIBUTES))
                .startsWith("{\"type\":\"event\",\"event_id\":\"00000000-0000-0001-0000-000000000001\""
                        + ",\"log_position\":4096,\"committed_at\":\"2026-01-01T00:00:00Z\",\"nas_id\":3"
                        + ",\"nas_device\":\"aa:bb:cc:dd:ee:ff\",\"server_id\":1"
                        + ",\"session_key\":\"00000000-0000-0002-0000-000000000002\",\"acct_session_id\":\"s-1\""
                        + ",\"status_type\":3,\"outcome\":\"applied\",\"session_seconds\":600"
                        + ",\"source_event_at\":\"2025-12-31T23:59:59Z\",\"input_octets\":1000,\"output_octets\":2000"
                        + ",\"user_name\":\"alice\",\"framed_ip\":\"100.64.0.10\",\"nas_ip\":null"
                        + ",\"calling_station_id\":null,\"terminate_cause\":null,\"acct_multi_session_id\":null"
                        + ",\"attribute_format\":1,\"attributes\":{")
                .contains("\"NAS-Port-Type\"")
                .doesNotContain("User-Name")
                .endsWith("}}")
                .doesNotContain("\n");
    }

    @Test
    void aNasWideEventWithoutOptionalValues() {
        ExportEvent e = new ExportEvent(
                EVENT, 1, 0, 3, 2, null, null, 7, ExportEvent.EventOutcome.STALE, null, null, 0, 0, null);
        assertThat(ExportJson.event(e, ATTRIBUTES))
                .isEqualTo("{\"type\":\"event\",\"event_id\":\"00000000-0000-0001-0000-000000000001\""
                        + ",\"log_position\":1,\"committed_at\":\"1970-01-01T00:00:00Z\",\"nas_id\":3"
                        + ",\"nas_device\":null,\"server_id\":2,\"session_key\":null,\"acct_session_id\":null"
                        + ",\"status_type\":7,\"outcome\":\"stale\",\"session_seconds\":null"
                        + ",\"source_event_at\":null,\"input_octets\":0,\"output_octets\":0,\"user_name\":null"
                        + ",\"framed_ip\":null,\"nas_ip\":null,\"calling_station_id\":null,\"terminate_cause\":null"
                        + ",\"acct_multi_session_id\":null,\"attribute_format\":1,\"attributes\":null}");
    }

    @Test
    void anActiveSessionCarriesItsCommonValues() {
        SessionSnapshot s = new SessionSnapshot(
                SESSION,
                4096,
                3,
                "s-\"1\"",
                SessionSnapshot.State.ACTIVE,
                SessionSnapshot.CloseCause.NONE,
                3,
                600L,
                1000,
                2000,
                1_767_225_600_000L,
                1_767_225_000_000L,
                null,
                section());
        assertThat(ExportJson.session(s, ATTRIBUTES))
                .isEqualTo("{\"type\":\"session\",\"session_key\":\"00000000-0000-0002-0000-000000000002\""
                        + ",\"version\":4096,\"nas_id\":3,\"nas_device\":null,\"acct_session_id\":\"s-\\\"1\\\"\""
                        + ",\"state\":\"active\",\"close_cause\":\"none\",\"status_type\":3,\"session_seconds\":600"
                        + ",\"input_octets\":1000,\"output_octets\":2000"
                        + ",\"last_received_at\":\"2026-01-01T00:00:00Z\",\"started_at\":\"2025-12-31T23:50:00Z\""
                        + ",\"stopped_at\":null,\"user_name\":\"alice\",\"framed_ip\":\"100.64.0.10\",\"nas_ip\":null"
                        + ",\"calling_station_id\":null,\"terminate_cause\":null,\"acct_multi_session_id\":null}");
    }

    @Test
    void aClosureWithoutAnEventHasNoCommonValues() {
        SessionSnapshot s = new SessionSnapshot(
                SESSION,
                8192,
                3,
                null,
                SessionSnapshot.State.STOPPED,
                SessionSnapshot.CloseCause.IDLE_TIMEOUT,
                3,
                null,
                1000,
                2000,
                1_767_225_600_000L,
                null,
                1_767_225_600_000L,
                null);
        StringBuilder out = new StringBuilder("x");
        ExportJson.session(out, s, ATTRIBUTES);
        assertThat(out.toString())
                .isEqualTo("x{\"type\":\"session\",\"session_key\":\"00000000-0000-0002-0000-000000000002\""
                        + ",\"version\":8192,\"nas_id\":3,\"nas_device\":null,\"acct_session_id\":null"
                        + ",\"state\":\"stopped\",\"close_cause\":\"idle_timeout\",\"status_type\":3"
                        + ",\"session_seconds\":null,\"input_octets\":1000,\"output_octets\":2000"
                        + ",\"last_received_at\":\"2026-01-01T00:00:00Z\",\"started_at\":null"
                        + ",\"stopped_at\":\"2026-01-01T00:00:00Z\"}");
    }
}

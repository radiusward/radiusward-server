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

    /** ADR 0074, V4b: another virtual server's records name it; default's and unknown ones read as before. */
    @Test
    void aVirtualServersRecordsNameIt() {
        ExportEvent e = new ExportEvent(
                EVENT,
                1,
                0,
                3,
                1,
                SESSION,
                "s-1",
                1,
                ExportEvent.EventOutcome.APPLIED,
                null,
                null,
                0,
                0,
                section(),
                null,
                "harbour");
        assertThat(ExportJson.event(e, ATTRIBUTES))
                .contains(",\"nas_device\":null,\"virtual_server\":\"harbour\"," + "\"server_id\":1");
        ExportEvent onDefault = new ExportEvent(
                EVENT,
                1,
                0,
                3,
                1,
                SESSION,
                "s-1",
                1,
                ExportEvent.EventOutcome.APPLIED,
                null,
                null,
                0,
                0,
                section(),
                null,
                "default");
        assertThat(ExportJson.event(onDefault, ATTRIBUTES)).doesNotContain("virtual_server");
        SessionSnapshot s = new SessionSnapshot(
                SESSION,
                1,
                3,
                "s-1",
                SessionSnapshot.State.ACTIVE,
                SessionSnapshot.CloseCause.NONE,
                1,
                null,
                0,
                0,
                0,
                null,
                null,
                section(),
                null,
                "harbour");
        assertThat(ExportJson.session(s, ATTRIBUTES))
                .contains(",\"nas_device\":null,\"virtual_server\":\"harbour\"," + "\"acct_session_id\":\"s-1\"");
        SessionSnapshot unknown = new SessionSnapshot(
                SESSION,
                2,
                3,
                null,
                SessionSnapshot.State.STOPPED,
                SessionSnapshot.CloseCause.IDLE_TIMEOUT,
                1,
                null,
                0,
                0,
                0,
                null,
                0L,
                null,
                null,
                null);
        assertThat(ExportJson.session(unknown, ATTRIBUTES)).doesNotContain("virtual_server");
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

    /** {@link ExportJson} before X4, built as a string: the reference for the bytes. */
    private static String referenceEvent(io.radiusward.radius.dictionary.Dictionary dictionary, ExportEvent e) {
        Attributes.Common c = ATTRIBUTES.common(e.rawAttributes());
        StringBuilder out = new StringBuilder("{\"type\":\"event\",\"event_id\":\"")
                .append(e.eventId())
                .append('"');
        f(out, "log_position", e.logPosition());
        f(out, "committed_at", java.time.Instant.ofEpochMilli(e.commitTime()).toString());
        f(out, "nas_id", e.nasId());
        f(out, "nas_device", e.nasDevice());
        f(out, "server_id", e.serverId());
        f(out, "session_key", e.sessionKey() == null ? null : e.sessionKey().toString());
        f(out, "acct_session_id", e.acctSessionId());
        f(out, "status_type", e.statusType());
        f(out, "outcome", e.outcome().name().toLowerCase(java.util.Locale.ROOT));
        f(out, "session_seconds", e.sessionTime());
        f(
                out,
                "source_event_at",
                e.eventTimestamp() == null
                        ? null
                        : java.time.Instant.ofEpochSecond(e.eventTimestamp()).toString());
        f(out, "input_octets", e.inputOctets());
        f(out, "output_octets", e.outputOctets());
        referenceCommon(out, c);
        f(out, "attribute_format", Attributes.JSON_FORMAT);
        String json = AttributesTest.reference(dictionary, e.rawAttributes(), Attributes.COMMON_NAMES);
        return out.append(",\"attributes\":")
                .append(json == null ? "null" : json)
                .append('}')
                .toString();
    }

    private static String referenceSession(SessionSnapshot s) {
        StringBuilder out = new StringBuilder("{\"type\":\"session\",\"session_key\":\"")
                .append(s.sessionKey())
                .append('"');
        f(out, "version", s.projectionVersion());
        f(out, "nas_id", s.nasId());
        f(out, "nas_device", s.nasDevice());
        f(out, "acct_session_id", s.acctSessionId());
        f(out, "state", s.state().name().toLowerCase(java.util.Locale.ROOT));
        f(out, "close_cause", s.closeCause().name().toLowerCase(java.util.Locale.ROOT));
        f(out, "status_type", s.statusType());
        f(out, "session_seconds", s.sessionTime());
        f(out, "input_octets", s.inputOctets());
        f(out, "output_octets", s.outputOctets());
        f(
                out,
                "last_received_at",
                java.time.Instant.ofEpochMilli(s.lastReceivedAt()).toString());
        f(
                out,
                "started_at",
                s.startedAt() == null
                        ? null
                        : java.time.Instant.ofEpochMilli(s.startedAt()).toString());
        f(
                out,
                "stopped_at",
                s.stoppedAt() == null
                        ? null
                        : java.time.Instant.ofEpochMilli(s.stoppedAt()).toString());
        if (s.rawAttributes() != null) {
            referenceCommon(out, ATTRIBUTES.common(s.rawAttributes()));
        }
        return out.append('}').toString();
    }

    private static void referenceCommon(StringBuilder out, Attributes.Common c) {
        f(out, "user_name", c.userName());
        f(out, "framed_ip", c.framedIp());
        f(out, "nas_ip", c.nasIp());
        f(out, "calling_station_id", c.callingStationId());
        f(out, "terminate_cause", c.terminateCause());
        f(out, "acct_multi_session_id", c.acctMultiSessionId());
    }

    private static void f(StringBuilder out, String name, Object value) {
        out.append(",\"").append(name).append("\":");
        if (value == null) {
            out.append("null");
        } else if (value instanceof Number) {
            out.append(value);
        } else {
            Json.quote(out, value.toString());
        }
    }

    @Test
    void recordBytesEqualTheStringsTheyReplace() {
        io.radiusward.radius.dictionary.Dictionary dictionary = DictionaryLoader.loadBundled();
        java.util.SplittableRandom random = new java.util.SplittableRandom(4627);
        String[] texts = {null, "", "s-1", "a\"b\\c", "tab\there", "é€😀", "\u0001ctl", "bng-01:0/1/0/100"};
        JsonBytes out = new JsonBytes();
        for (int n = 0; n < 5_000; n++) {
            UnsafeBuffer buffer = new UnsafeBuffer(new byte[RadiusPacket.MAX_LENGTH]);
            RadiusPacketEncoder encoder = new RadiusPacketEncoder().wrap(buffer, 0);
            encoder.header(RadiusCode.ACCOUNTING_REQUEST, 1);
            encoder.attribute(1, ("user-" + n).getBytes(StandardCharsets.US_ASCII));
            if (random.nextBoolean()) {
                encoder.attribute(8, new byte[] {10, 0, (byte) (n >> 8), (byte) n});
            }
            for (int a = random.nextInt(6); a > 0; a--) {
                encoder.vendorAttribute(9, 1, ("k" + a + "=v\"" + random.nextInt(99)).getBytes(StandardCharsets.UTF_8));
            }
            if (random.nextInt(4) == 0) {
                encoder.attribute(25, new byte[] {(byte) random.nextInt(256), 0, 1});
            }
            int length = encoder.finish();
            byte[] raw = random.nextInt(10) == 0
                    ? null
                    : Arrays.copyOfRange(buffer.byteArray(), RadiusPacket.HEADER_LENGTH, length);
            ExportEvent e = new ExportEvent(
                    new UUID(random.nextLong(), random.nextLong()),
                    random.nextLong(1L << 40),
                    random.nextLong(4_000_000_000_000L),
                    random.nextInt(),
                    random.nextInt(4),
                    random.nextBoolean() ? null : new UUID(random.nextLong(), random.nextLong()),
                    texts[random.nextInt(texts.length)],
                    random.nextInt(9),
                    ExportEvent.EventOutcome.values()[random.nextInt(ExportEvent.EventOutcome.values().length)],
                    random.nextBoolean() ? null : random.nextLong(1L << 32),
                    random.nextBoolean() ? null : random.nextLong(4_000_000_000L),
                    random.nextLong(),
                    random.nextLong(),
                    raw,
                    texts[random.nextInt(texts.length)]);
            out.reset();
            ExportJson.event(out, e, ATTRIBUTES);
            assertThat(out.toByteArray())
                    .isEqualTo(referenceEvent(dictionary, e).getBytes(StandardCharsets.UTF_8));
            SessionSnapshot s = new SessionSnapshot(
                    new UUID(random.nextLong(), random.nextLong()),
                    random.nextLong(),
                    random.nextInt(),
                    texts[random.nextInt(texts.length)],
                    SessionSnapshot.State.values()[random.nextInt(2)],
                    SessionSnapshot.CloseCause.values()[random.nextInt(SessionSnapshot.CloseCause.values().length)],
                    random.nextInt(9),
                    random.nextBoolean() ? null : random.nextLong(1L << 32),
                    random.nextLong(),
                    random.nextLong(),
                    random.nextLong(4_000_000_000_000L),
                    random.nextBoolean() ? null : random.nextLong(4_000_000_000_000L),
                    random.nextBoolean() ? null : random.nextLong(4_000_000_000_000L),
                    raw,
                    texts[random.nextInt(texts.length)]);
            out.reset();
            ExportJson.session(out, s, ATTRIBUTES);
            assertThat(out.toByteArray()).isEqualTo(referenceSession(s).getBytes(StandardCharsets.UTF_8));
        }
    }
}

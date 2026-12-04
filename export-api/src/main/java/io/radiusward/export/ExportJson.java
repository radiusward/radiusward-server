/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import java.time.Instant;
import java.util.Locale;

/**
 * The JSON record of an exported event or session, the same for every sink that writes JSON (the file sink's lines,
 * the Kafka sink's record values): {@code {"type":"event",…}} and {@code {"type":"session",…}}, with the typed common
 * values and, for events, the canonical attribute JSON ({@link Attributes#JSON_FORMAT}). One object per call, without
 * a line break.
 */
public final class ExportJson {

    private ExportJson() {}

    /** The record of an event. */
    public static String event(ExportEvent e, Attributes attributes) {
        StringBuilder out = new StringBuilder(512);
        event(out, e, attributes);
        return out.toString();
    }

    /** The record of a session snapshot. */
    public static String session(SessionSnapshot s, Attributes attributes) {
        StringBuilder out = new StringBuilder(384);
        session(out, s, attributes);
        return out.toString();
    }

    /** Appends the record of an event. */
    public static void event(StringBuilder out, ExportEvent e, Attributes attributes) {
        Attributes.Common common = attributes.common(e.rawAttributes());
        out.append("{\"type\":\"event\",\"event_id\":\"").append(e.eventId()).append('"');
        field(out, "log_position", e.logPosition());
        field(out, "committed_at", Instant.ofEpochMilli(e.commitTime()).toString());
        field(out, "nas_id", e.nasId());
        field(out, "nas_device", e.nasDevice());
        field(out, "server_id", e.serverId());
        field(out, "session_key", e.sessionKey() == null ? null : e.sessionKey().toString());
        field(out, "acct_session_id", e.acctSessionId());
        field(out, "status_type", e.statusType());
        field(out, "outcome", e.outcome().name().toLowerCase(Locale.ROOT));
        field(out, "session_seconds", e.sessionTime());
        field(
                out,
                "source_event_at",
                e.eventTimestamp() == null
                        ? null
                        : Instant.ofEpochSecond(e.eventTimestamp()).toString());
        field(out, "input_octets", e.inputOctets());
        field(out, "output_octets", e.outputOctets());
        common(out, common);
        field(out, "attribute_format", Attributes.JSON_FORMAT);
        String json = attributes.json(e.rawAttributes(), Attributes.COMMON_NAMES);
        out.append(",\"attributes\":").append(json == null ? "null" : json).append('}');
    }

    /** Appends the record of a session snapshot. */
    public static void session(StringBuilder out, SessionSnapshot s, Attributes attributes) {
        out.append("{\"type\":\"session\",\"session_key\":\"")
                .append(s.sessionKey())
                .append('"');
        field(out, "version", s.projectionVersion());
        field(out, "nas_id", s.nasId());
        field(out, "nas_device", s.nasDevice());
        field(out, "acct_session_id", s.acctSessionId());
        field(out, "state", s.state().name().toLowerCase(Locale.ROOT));
        field(out, "close_cause", s.closeCause().name().toLowerCase(Locale.ROOT));
        field(out, "status_type", s.statusType());
        field(out, "session_seconds", s.sessionTime());
        field(out, "input_octets", s.inputOctets());
        field(out, "output_octets", s.outputOctets());
        field(out, "last_received_at", Instant.ofEpochMilli(s.lastReceivedAt()).toString());
        field(
                out,
                "started_at",
                s.startedAt() == null
                        ? null
                        : Instant.ofEpochMilli(s.startedAt()).toString());
        field(
                out,
                "stopped_at",
                s.stoppedAt() == null
                        ? null
                        : Instant.ofEpochMilli(s.stoppedAt()).toString());
        if (s.rawAttributes() != null) {
            common(out, attributes.common(s.rawAttributes()));
        }
        out.append('}');
    }

    private static void common(StringBuilder out, Attributes.Common c) {
        field(out, "user_name", c.userName());
        field(out, "framed_ip", c.framedIp());
        field(out, "nas_ip", c.nasIp());
        field(out, "calling_station_id", c.callingStationId());
        field(out, "terminate_cause", c.terminateCause());
        field(out, "acct_multi_session_id", c.acctMultiSessionId());
    }

    private static void field(StringBuilder out, String name, Object value) {
        out.append(",\"").append(name).append("\":");
        if (value == null) {
            out.append("null");
        } else if (value instanceof Number) {
            out.append(value);
        } else {
            Json.quote(out, value.toString());
        }
    }
}

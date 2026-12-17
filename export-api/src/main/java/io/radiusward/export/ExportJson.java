/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import java.time.Instant;
import java.util.Locale;
import java.util.UUID;

/**
 * The JSON record of an exported event, session or TACACS+ accounting record, the same for every sink that writes JSON
 * (the file sink's lines, the Kafka sink's record values): {@code {"type":"event",…}}, {@code {"type":"session",…}}
 * and {@code {"type":"tacacs",…}}, with the typed common values and, for events, the canonical attribute JSON
 * ({@link Attributes#JSON_FORMAT}). One object per call, without a line break.
 */
public final class ExportJson {

    private ExportJson() {}

    /** The record of an event. */
    public static String event(ExportEvent e, Attributes attributes) {
        JsonBytes out = new JsonBytes();
        event(out, e, attributes);
        return out.toString();
    }

    /** The record of a session snapshot. */
    public static String session(SessionSnapshot s, Attributes attributes) {
        JsonBytes out = new JsonBytes();
        session(out, s, attributes);
        return out.toString();
    }

    /** Appends the record of an event. */
    public static void event(StringBuilder out, ExportEvent e, Attributes attributes) {
        out.append(event(e, attributes));
    }

    /** Appends the record of a session snapshot. */
    public static void session(StringBuilder out, SessionSnapshot s, Attributes attributes) {
        out.append(session(s, attributes));
    }

    /**
     * Appends the record of an event as UTF-8 bytes, the bytes of {@link #event(ExportEvent, Attributes)} (ADR 0071
     * X4): the attribute JSON goes straight from the raw attributes into {@code out}, no string per record.
     */
    public static void event(JsonBytes out, ExportEvent e, Attributes attributes) {
        Attributes.Common common = attributes.common(e.rawAttributes());
        out.ascii("{\"type\":\"event\",\"event_id\":\"");
        uuid(out, e.eventId());
        out.put('"');
        field(out, "log_position", e.logPosition());
        field(out, "committed_at", Instant.ofEpochMilli(e.commitTime()).toString());
        field(out, "nas_id", e.nasId());
        field(out, "nas_device", e.nasDevice());
        virtualServer(out, e.virtualServer());
        field(out, "server_id", e.serverId());
        name(out, "session_key");
        if (e.sessionKey() == null) {
            out.nul();
        } else {
            out.put('"');
            uuid(out, e.sessionKey());
            out.put('"');
        }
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
        name(out, "attributes");
        if (!attributes.writeJson(e.rawAttributes(), Attributes.COMMON_NAMES, out)) {
            out.nul();
        }
        out.put('}');
    }

    /** Appends the record of a session snapshot as UTF-8 bytes, those of {@link #session(SessionSnapshot, Attributes)}. */
    public static void session(JsonBytes out, SessionSnapshot s, Attributes attributes) {
        out.ascii("{\"type\":\"session\",\"session_key\":\"");
        uuid(out, s.sessionKey());
        out.put('"');
        field(out, "version", s.projectionVersion());
        field(out, "nas_id", s.nasId());
        field(out, "nas_device", s.nasDevice());
        virtualServer(out, s.virtualServer());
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
        out.put('}');
    }

    /** The record of a TACACS+ accounting record (ADR 0070). */
    public static String tacacs(TacacsRecord r) {
        JsonBytes out = new JsonBytes();
        tacacs(out, r);
        return out.toString();
    }

    /**
     * Appends the record of a TACACS+ accounting record as UTF-8 bytes: its identity and position, the record type
     * ({@code start}, {@code stop}, {@code watchdog}, {@code update}) with the device's flags, who and where, the
     * {@code task_id} for finding a session's records, and every argument in order as the device sent it.
     */
    public static void tacacs(JsonBytes out, TacacsRecord r) {
        out.ascii("{\"type\":\"tacacs\",\"event_id\":\"");
        uuid(out, r.eventId());
        out.put('"');
        field(out, "log_position", r.logPosition());
        field(out, "committed_at", Instant.ofEpochMilli(r.commitTime()).toString());
        field(out, "device_id", r.deviceId());
        field(out, "server_id", r.serverId());
        virtualServer(out, r.virtualServer()); // ADR 0074: left out for default, as for events
        field(out, "record", r.type());
        field(out, "flags", r.flags());
        field(out, "user", emptyAsNull(r.user()));
        field(out, "port", emptyAsNull(r.port()));
        field(out, "remote_address", emptyAsNull(r.remoteAddress()));
        field(out, "privilege_level", r.privilegeLevel());
        field(out, "authen_method", r.authenMethod());
        field(out, "authen_type", r.authenType());
        field(out, "authen_service", r.authenService());
        field(out, "task_id", r.argument("task_id"));
        name(out, "arguments");
        out.put('[');
        for (int i = 0; i < r.arguments().size(); i++) {
            if (i > 0) {
                out.put(',');
            }
            out.quoted(r.arguments().get(i));
        }
        out.put(']');
        out.put('}');
    }

    private static String emptyAsNull(String s) {
        return s == null || s.isEmpty() ? null : s;
    }

    private static void common(JsonBytes out, Attributes.Common c) {
        field(out, "user_name", c.userName());
        field(out, "framed_ip", c.framedIp());
        field(out, "nas_ip", c.nasIp());
        field(out, "calling_station_id", c.callingStationId());
        field(out, "terminate_cause", c.terminateCause());
        field(out, "acct_multi_session_id", c.acctMultiSessionId());
    }

    private static void name(JsonBytes out, String name) {
        out.ascii(",\"");
        out.ascii(name);
        out.ascii("\":");
    }

    private static void field(JsonBytes out, String name, String value) {
        name(out, name);
        if (value == null) {
            out.nul();
        } else {
            out.quoted(value);
        }
    }

    private static void field(JsonBytes out, String name, long value) {
        name(out, name);
        out.number(value);
    }

    private static void field(JsonBytes out, String name, Long value) {
        name(out, name);
        if (value == null) {
            out.nul();
        } else {
            out.number(value);
        }
    }

    private static void field(JsonBytes out, String name, Integer value) {
        name(out, name);
        if (value == null) {
            out.nul();
        } else {
            out.number(value);
        }
    }

    /** A UUID as {@link UUID#toString()} writes it. */
    private static void uuid(JsonBytes out, UUID id) {
        out.uuid(id.getMostSignificantBits(), id.getLeastSignificantBits());
    }

    /**
     * {@code virtual_server} (ADR 0074): only for one other than {@code default}, so {@code default}'s records read as
     * before virtual servers; absent too when a change does not know it (a closure without an event of its own).
     */
    private static void virtualServer(JsonBytes out, String virtualServer) {
        if (virtualServer != null && !virtualServer.equals("default")) {
            field(out, "virtual_server", virtualServer);
        }
    }
}

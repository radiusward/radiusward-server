/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import java.util.List;
import java.util.UUID;

/**
 * One TACACS+ accounting record the cluster committed (RFC 8907 §7, ADR 0070), as exported: a START, STOP or WATCHDOG
 * of a session or command, as the device sent it. Duplicates and refused records are never exported. Exported in
 * every storage mode: the record is the only form a TACACS+ audit trail has.
 *
 * @param eventId the record key: the RADIUS server's hash of the device, the record type and the whole record,
 *     identical for every resend of it, so a sink inserts it if absent by this id
 * @param logPosition position of the entry in the replicated log
 * @param commitTime cluster time of the entry (ms since the epoch); identical on every replay
 * @param deviceId the device's NAS entry ({@code nas.<name>.id})
 * @param serverId the RADIUS server that received it
 * @param flags {@link #START} (0x02), {@link #STOP} (0x04), {@link #WATCHDOG} (0x08), as the device set them
 * @param user the user the record is about; empty when the device sent none
 * @param port the device's port (a line such as {@code tty0}, {@code vty2}); empty when none
 * @param remoteAddress where the user came from; empty when none
 * @param arguments the record's arguments in order, each {@code name=value} (mandatory) or {@code name*value}
 *     (optional): {@code task_id}, {@code start_time}, {@code elapsed_time}, {@code service}, {@code cmd}, …
 * @param virtualServer the virtual server whose listener the device reached (ADR 0074): {@code default} for its own
 *     and for records from before RADIUS servers named it
 */
public record TacacsRecord(
        UUID eventId,
        long logPosition,
        long commitTime,
        int deviceId,
        int serverId,
        int flags,
        String user,
        String port,
        String remoteAddress,
        int privilegeLevel,
        int authenMethod,
        int authenType,
        int authenService,
        List<String> arguments,
        String virtualServer) {

    public static final int START = 0x02;
    public static final int STOP = 0x04;
    public static final int WATCHDOG = 0x08;

    public TacacsRecord {
        arguments = List.copyOf(arguments);
        virtualServer = virtualServer == null || virtualServer.isEmpty() ? "default" : virtualServer;
    }

    /** A record of {@code default}'s, as before virtual servers named theirs. */
    public TacacsRecord(
            UUID eventId,
            long logPosition,
            long commitTime,
            int deviceId,
            int serverId,
            int flags,
            String user,
            String port,
            String remoteAddress,
            int privilegeLevel,
            int authenMethod,
            int authenType,
            int authenService,
            List<String> arguments) {
        this(
                eventId,
                logPosition,
                commitTime,
                deviceId,
                serverId,
                flags,
                user,
                port,
                remoteAddress,
                privilegeLevel,
                authenMethod,
                authenType,
                authenService,
                arguments,
                "default");
    }

    public boolean isStart() {
        return (flags & START) != 0;
    }

    public boolean isStop() {
        return (flags & STOP) != 0;
    }

    public boolean isWatchdog() {
        return (flags & WATCHDOG) != 0;
    }

    /** The record type as the export formats name it: {@code start}, {@code stop}, {@code watchdog} or {@code update}. */
    public String type() {
        if (isStop()) {
            return "stop";
        }
        if (isWatchdog()) {
            return isStart() ? "update" : "watchdog"; // RFC 8907 §7.2: START with WATCHDOG is an update
        }
        return isStart() ? "start" : "unknown";
    }

    /** The value of the first argument called {@code name}, mandatory or optional; {@code null} without one. */
    public String argument(String name) {
        for (String a : arguments) {
            if (a.length() > name.length()
                    && a.startsWith(name)
                    && (a.charAt(name.length()) == '=' || a.charAt(name.length()) == '*')) {
                return a.substring(name.length() + 1);
            }
        }
        return null;
    }
}

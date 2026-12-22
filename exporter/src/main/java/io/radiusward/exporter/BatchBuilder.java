/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.exporter;

import io.radiusward.cluster.service.AccountingStateMachine;
import io.radiusward.cluster.service.LogApplier;
import io.radiusward.cluster.service.Outcomes;
import io.radiusward.cluster.service.SessionStore;
import io.radiusward.export.Batch;
import io.radiusward.export.ExportEvent;
import io.radiusward.export.SessionSnapshot;
import io.radiusward.protocol.AccountingCommandDecoder;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Turns what the replica decided into the next {@link Batch}: applied and stale events (duplicates and rejected
 * events are dropped) and the latest snapshot of every session that changed, including sessions closed by
 * Accounting-On/Off or the idle timeout. Entries at or below the start position are only replayed into the
 * replica, never exported again.
 */
public final class BatchBuilder implements StateMachineReplica.OutcomeListener, AccountingStateMachine.SessionListener {

    private final String sink;
    private final boolean keepEvents;
    private StateMachineReplica replica;
    private long startPosition;
    private long fromPosition;
    private long lastEventTime;
    private final List<ExportEvent> events = new ArrayList<>();
    private final List<io.radiusward.export.TacacsRecord> tacacs = new ArrayList<>();
    private final Map<UUID, SessionSnapshot> sessions = new LinkedHashMap<>();

    public BatchBuilder(String sink, boolean keepEvents) {
        this.sink = sink;
        this.keepEvents = keepEvents;
    }

    /** Connects the builder to the replica feeding it; nothing at or below {@code startPosition} is exported. */
    public void attach(StateMachineReplica replica, long startPosition) {
        this.replica = replica;
        this.startPosition = startPosition;
        this.fromPosition = startPosition;
        replica.machine().sessionListener(this);
        events.clear();
        sessions.clear();
        tacacs.clear();
    }

    /**
     * A TACACS+ accounting record the cluster committed: kept in every storage mode, since the record is the only form
     * a TACACS+ audit trail has. Duplicates and records refused for the export lag are not exported, as for events.
     */
    @Override
    public void onTacacs(long position, long timestamp, int result, LogApplier applier) {
        if (position <= startPosition) {
            return;
        }
        lastEventTime = timestamp;
        if (result != Outcomes.APPLIED) {
            return;
        }
        io.radiusward.protocol.TacacsAccountingDecoder r = applier.tacacsRecord();
        String user = text(r.userLength(), (b, n) -> r.getUser(b, 0, n));
        String port = text(r.portLength(), (b, n) -> r.getPort(b, 0, n));
        String remote = text(r.remoteAddressLength(), (b, n) -> r.getRemoteAddress(b, 0, n));
        byte[] raw = new byte[r.argumentsLength()];
        r.getArguments(raw, 0, raw.length);
        String virtualServer = r.virtualServer(); // after the fields before it; empty before schema version 11
        tacacs.add(new io.radiusward.export.TacacsRecord(
                new UUID(r.recordKeyHi(), r.recordKeyLo()),
                position,
                timestamp,
                r.deviceId(),
                r.serverId(),
                r.flags(),
                user,
                port,
                remote,
                r.privilegeLevel(),
                r.authenMethod(),
                r.authenType(),
                r.authenService(),
                arguments(raw),
                virtualServer));
    }

    private interface Reader {
        void read(byte[] into, int length);
    }

    private static String text(int length, Reader reader) {
        byte[] bytes = new byte[length];
        reader.read(bytes, length);
        return new String(bytes, java.nio.charset.StandardCharsets.UTF_8);
    }

    /** The record's arguments as the RADIUS server wrote them: each a length byte, then the argument. */
    static List<String> arguments(byte[] raw) {
        List<String> arguments = new ArrayList<>();
        int at = 0;
        while (at < raw.length) {
            int n = Math.min(raw[at] & 0xFF, raw.length - at - 1);
            arguments.add(new String(raw, at + 1, n, java.nio.charset.StandardCharsets.UTF_8));
            at += 1 + n;
        }
        return arguments;
    }

    @Override
    public void onCommand(long position, long timestamp, int outcome, LogApplier applier) {
        if (position <= startPosition) {
            return;
        }
        lastEventTime = timestamp;
        if (outcome != Outcomes.APPLIED && outcome != Outcomes.STALE && outcome != Outcomes.MERGED) {
            return;
        }
        boolean created = replica.machine().lastCreated();
        AccountingCommandDecoder c = applier.command();
        int statusType = (int) c.statusType();
        boolean nasWide = statusType == AccountingStateMachine.STATUS_ACCOUNTING_ON
                || statusType == AccountingStateMachine.STATUS_ACCOUNTING_OFF;
        UUID sessionKey = nasWide ? null : new UUID(c.sessionKeyHi(), c.sessionKeyLo());
        String acctSessionId = c.sessionId();
        byte[] raw = new byte[c.rawAttributesLength()];
        c.getRawAttributes(raw, 0, raw.length);
        // protocol v3 (ADR 0019): nasId is the device scope, nasClientId the configured entry
        boolean v3 = c.actingVersion() >= 3;
        int nasId = v3 ? c.nasClientId() : c.nasId();
        String device = v3 ? c.nasDevice() : "";
        String nasDevice = device.isEmpty() ? null : device;
        // protocol v10 (ADR 0074, V4b): the virtual server, read after nasDevice; empty or older: default
        String named = c.actingVersion() >= 10 ? c.virtualServer() : "";
        String virtualServer = named.isEmpty() ? "default" : named;
        Long sessionTime = c.flags().sessionTimePresent() ? c.sessionTime() : null;
        if (keepEvents) {
            events.add(new ExportEvent(
                    new UUID(c.exactKeyHi(), c.exactKeyLo()),
                    position,
                    timestamp,
                    nasId,
                    c.serverId(),
                    sessionKey,
                    acctSessionId,
                    statusType,
                    switch (outcome) {
                        case Outcomes.APPLIED -> ExportEvent.EventOutcome.APPLIED;
                        case Outcomes.MERGED -> ExportEvent.EventOutcome.MERGED;
                        default -> ExportEvent.EventOutcome.STALE;
                    },
                    sessionTime,
                    c.flags().eventTimestampPresent() ? c.eventTimestamp() : null,
                    c.inputOctets(),
                    c.outputOctets(),
                    raw,
                    nasDevice,
                    virtualServer));
        }
        if (sessionKey == null || (outcome != Outcomes.APPLIED && outcome != Outcomes.MERGED)) {
            return; // stale events do not change the session; NAS-wide events close sessions via the listener
        }
        SessionStore store = replica.machine().store();
        int slot = store.find(c.sessionKeyHi(), c.sessionKeyLo());
        boolean start = statusType == AccountingStateMachine.STATUS_START;
        long eventTime = c.flags().eventTimestampPresent() ? c.eventTimestamp() * 1000 : timestamp;
        if (outcome == Outcomes.MERGED) {
            // a late Start: the session keeps its progress; only its start time (when the NAS sent one) is new
            boolean hasTime = (store.flags(slot) & AccountingStateMachine.FLAG_SESSION_TIME) != 0;
            put(new SessionSnapshot(
                    sessionKey,
                    position,
                    nasId,
                    acctSessionId,
                    SessionSnapshot.State.ACTIVE,
                    SessionSnapshot.CloseCause.NONE,
                    store.statusType(slot),
                    hasTime ? store.sessionTime(slot) : null,
                    store.inputOctets(slot),
                    store.outputOctets(slot),
                    timestamp,
                    c.flags().eventTimestampPresent() ? eventTime : null,
                    null,
                    raw,
                    nasDevice,
                    virtualServer));
            return;
        }
        boolean stop = statusType == AccountingStateMachine.STATUS_STOP;
        boolean stopped = slot >= 0 ? store.state(slot) == SessionStore.STOPPED : stop;
        Long startedAt = null;
        if (start) {
            startedAt = eventTime;
        } else if (created) {
            // first seen by an Interim or Stop (Start lost or late): the start is the event time minus the session time
            startedAt = sessionTime == null ? eventTime : eventTime - sessionTime * 1000;
        }
        put(new SessionSnapshot(
                sessionKey,
                position,
                nasId,
                acctSessionId,
                stopped ? SessionSnapshot.State.STOPPED : SessionSnapshot.State.ACTIVE,
                stop ? SessionSnapshot.CloseCause.STOP : SessionSnapshot.CloseCause.NONE,
                statusType,
                sessionTime,
                c.inputOctets(),
                c.outputOctets(),
                timestamp,
                startedAt,
                stop ? timestamp : null,
                raw,
                nasDevice,
                virtualServer));
    }

    /**
     * Keeps the latest snapshot of a session in this batch. What an earlier snapshot of the same batch knew and this one
     * does not (a closure without an event knows only the session) is carried over: the start time, the session id, the
     * attributes, the NAS device and the virtual server (ADR 0074), since sinks keep a stored value only when a snapshot
     * has none, and within one batch only the last snapshot reaches them.
     */
    private void put(SessionSnapshot s) {
        SessionSnapshot p = sessions.get(s.sessionKey());
        if (p != null
                && ((s.startedAt() == null && p.startedAt() != null)
                        || (s.acctSessionId() == null && p.acctSessionId() != null)
                        || (s.rawAttributes() == null && p.rawAttributes() != null)
                        || (s.nasDevice() == null && p.nasDevice() != null)
                        || (s.virtualServer() == null && p.virtualServer() != null))) {
            s = new SessionSnapshot(
                    s.sessionKey(),
                    s.projectionVersion(),
                    s.nasId(),
                    s.acctSessionId() != null ? s.acctSessionId() : p.acctSessionId(),
                    s.state(),
                    s.closeCause(),
                    s.statusType(),
                    s.sessionTime(),
                    s.inputOctets(),
                    s.outputOctets(),
                    s.lastReceivedAt(),
                    s.startedAt() != null ? s.startedAt() : p.startedAt(),
                    s.stoppedAt(),
                    s.rawAttributes() != null ? s.rawAttributes() : p.rawAttributes(),
                    s.nasDevice() != null ? s.nasDevice() : p.nasDevice(),
                    s.virtualServer() != null ? s.virtualServer() : p.virtualServer());
        }
        sessions.put(s.sessionKey(), s);
    }

    @Override
    public void onSessionClosed(int slot, int cause, long now) {
        long position = replica.position();
        if (position <= startPosition) {
            return;
        }
        SessionStore store = replica.machine().store();
        UUID key = new UUID(store.keyHi(slot), store.keyLo(slot));
        boolean hasTime = (store.flags(slot) & AccountingStateMachine.FLAG_SESSION_TIME) != 0;
        // a lost Stop: the session ended with its last event, not when the sweep noticed (up to the idle timeout
        // later); after Accounting-On/Off the NAS restart is the end
        long ended = cause == CAUSE_NAS_RESTART ? now : store.lastSeen(slot) * 1000L;
        put(new SessionSnapshot(
                key,
                position,
                store.nasId(slot), // for a device behind NAT its scope (ADR 0019)
                null,
                SessionSnapshot.State.STOPPED,
                switch (cause) {
                    case CAUSE_NAS_RESTART -> SessionSnapshot.CloseCause.NAS_RESTART;
                    case CAUSE_OPERATOR -> SessionSnapshot.CloseCause.OPERATOR;
                    default -> SessionSnapshot.CloseCause.IDLE_TIMEOUT;
                },
                store.statusType(slot),
                hasTime ? store.sessionTime(slot) : null,
                store.inputOctets(slot),
                store.outputOctets(slot),
                ended,
                null,
                ended,
                null));
    }

    /** Rows waiting to be written (events, distinct sessions and TACACS+ records). */
    public int rows() {
        return events.size() + sessions.size() + tacacs.size();
    }

    /** Whether the replica has read past the last batch (also through entries without rows, e.g. checkpoints). */
    public boolean hasProgress() {
        return replica.position() > fromPosition;
    }

    /** The batch up to the replica's position; starts the next one. */
    public Batch take(long epoch) {
        long to = replica.position();
        Batch batch = new Batch(
                sink,
                epoch,
                fromPosition,
                to,
                lastEventTime,
                List.copyOf(events),
                List.copyOf(sessions.values()),
                List.copyOf(tacacs));
        fromPosition = to;
        events.clear();
        sessions.clear();
        tacacs.clear();
        return batch;
    }
}

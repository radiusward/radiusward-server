/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static io.radiusward.radius.codec.attributes.Ietf.CALLING_STATION_ID;
import static io.radiusward.radius.codec.attributes.Ietf.STATE;
import static io.radiusward.radius.codec.attributes.Ietf.USER_NAME;

import com.sun.net.httpserver.HttpHandler;
import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.codec.VendorFormats;
import io.radiusward.radius.dictionary.Dictionary;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import org.agrona.DirectBuffer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Per-request debug traces (ADR 0052): Access-Requests that match a condition — a user, a NAS entry or a
 * Calling-Station-Id — are logged with their attributes, the decisions taken (store, groups, checks, limits, pools,
 * rules) and the reply, to the logger {@code io.radiusward.trace}. Conditions come from {@code trace.users},
 * {@code trace.nas} and {@code trace.stations}, or for a while from the management API ({@code trace.api.token}).
 * Secrets (passwords, MS-CHAP and EAP payloads, keys, the Message-Authenticator) are never written. Without conditions
 * a request costs one volatile read.
 */
final class Tracer {

    static final Logger TRACE = LogManager.getLogger("io.radiusward.trace");

    /** The longest a condition from the API lasts. */
    static final Duration MAX_FOR = Duration.ofHours(24);

    enum Kind {
        USER,
        NAS,
        STATION
    }

    /**
     * What to trace, until when ({@code until} in clock milliseconds; {@code Long.MAX_VALUE} for configured ones);
     * {@code virtualServer} limits it to requests on that virtual server's ports (set with its own token, ADR 0074
     * V4c), {@code null} for any.
     */
    record Condition(Kind kind, String value, long until, String virtualServer, String id, String by, String reason) {

        Condition(Kind kind, String value, long until, String virtualServer) {
            this(kind, value, until, virtualServer, null, null, null);
        }

        Condition(Kind kind, String value, long until) {
            this(kind, value, until, null);
        }
    }

    /**
     * A finished trace as it is kept (ADR 0052, amended): when, where, under which condition, whose, the decision, how
     * long it took, the request's and reply's attributes (secrets as their length) and the steps as {@code [stage,
     * text]} pairs in JSON.
     */
    record Row(
            Instant time,
            String virtualServer,
            String conditionId,
            String user,
            String station,
            String nas,
            String decision,
            long micros,
            String request,
            String steps,
            String reply,
            String conversation,
            int round,
            String protocol) {

        /** A RADIUS request, of an EAP conversation or not. */
        Row(
                Instant time,
                String virtualServer,
                String conditionId,
                String user,
                String station,
                String nas,
                String decision,
                long micros,
                String request,
                String steps,
                String reply,
                String conversation,
                int round) {
            this(
                    time,
                    virtualServer,
                    conditionId,
                    user,
                    station,
                    nas,
                    decision,
                    micros,
                    request,
                    steps,
                    reply,
                    conversation,
                    round,
                    AuthLog.RADIUS);
        }

        /** A request that is not one round of an EAP conversation. */
        Row(
                Instant time,
                String virtualServer,
                String conditionId,
                String user,
                String station,
                String nas,
                String decision,
                long micros,
                String request,
                String steps,
                String reply) {
            this(
                    time,
                    virtualServer,
                    conditionId,
                    user,
                    station,
                    nas,
                    decision,
                    micros,
                    request,
                    steps,
                    reply,
                    null,
                    0);
        }
    }

    /** The steps of one traced request. */
    static final class Trace {
        /** The virtual server the request arrived on (ADR 0074, V4); {@code null} or {@code default}: not shown. */
        String virtualServer;

        final StringBuilder steps = new StringBuilder();
        final long started = System.nanoTime();
        boolean reason;
        /** The condition that matched, whose request, from where: kept with the trace. */
        String conditionId;

        String user;
        String station;
        String nas;
        String request;
        String reply;
        /** Each step with its stage, in order: what a page lays out. */
        final List<String[]> stages = new ArrayList<>();
        /** The EAP conversation this request is a round of, and which round (from 1); {@code null} and 0 otherwise. */
        String conversation;

        /** {@code tacacs} for a TACACS+ login or authorization (ADR 0070), else RADIUS. */
        String protocol = AuthLog.RADIUS;

        int round;

        /**
         * Taken past this second's cap because it may be a later round of a traced EAP conversation: kept only if it
         * is ({@link #conversation} set), so a conversation's trace has no gap.
         */
        boolean overCap;

        /** Characters of the steps kept so far: a trace waiting for the database stays small. */
        private int kept;

        void note(String step) {
            steps.append("\n  ").append(step);
            keep(stage(step), step);
        }

        /** A step that explains a reject or a missing answer. */
        void because(String step) {
            steps.append("\n  ").append(step);
            keep("decision", step);
            reason = true;
        }

        private void keep(String stage, String step) {
            if (kept > TraceText.MAX_STEPS_TEXT) {
                return; // the note below says so already
            }
            String text = TraceText.storable(step, TraceText.MAX_TEXT);
            kept += text.length();
            stages.add(new String[] {stage, text});
            if (kept > TraceText.MAX_STEPS_TEXT) {
                stages.add(new String[] {"check", "… further steps left out of the kept trace (the log has them)"});
            }
        }

        /** The stage a step belongs to, from how the steps begin: request, store, group, check, pool, reply. */
        static String stage(String step) {
            if (step.startsWith("request: ")) {
                return "request";
            }
            if (step.startsWith("reply: ")) {
                return "reply";
            }
            if (step.startsWith("group ")) {
                return "group";
            }
            if (step.startsWith("store ")
                    || step.startsWith("found in ")
                    || step.startsWith("user found in ")
                    || step.startsWith("user not in any store")
                    || step.startsWith("identity store")) {
                return "store";
            }
            if (step.startsWith("address from pool ")
                    || step.startsWith("IP pool ")
                    || step.startsWith("no such pool: ")) {
                return "pool"; // by how a pool's steps begin: a user or NAS named pool-… is not a pool
            }
            if (step.startsWith("TLS")) {
                return "tls";
            }
            if (step.startsWith("TACACS+")) {
                return "tacacs";
            }
            if (step.startsWith("rule ")) {
                return "rule";
            }
            if (step.startsWith("tunnel") || step.startsWith("inner ")) {
                return "tunnel";
            }
            if (step.startsWith("EAP")) {
                return "eap";
            }
            return "check";
        }
    }

    private static final AtomicLong CONVERSATIONS = new AtomicLong();

    /** A new id for an EAP conversation's traces: unique on this server, short enough to read. */
    static String conversationId(long nowMillis) {
        return "e" + Long.toString(nowMillis, 36) + Long.toString(CONVERSATIONS.incrementAndGet(), 36);
    }

    /** Traces a second this server keeps at most ({@code trace.max.per.second}): a broad condition traces a sample. */
    static final int MAX_PER_SECOND = 50;

    private final int maxPerSecond;
    private long second;
    private int inSecond;
    private final AtomicLong capped = new AtomicLong();
    private final AtomicLong ids = new AtomicLong();
    private volatile Consumer<Row> store;

    /** Where finished traces are kept besides the log line: the authentication log's database (ADR 0052, amended). */
    void store(Consumer<Row> store) {
        this.store = store;
    }

    /** Traces left out since the start because their second was full. */
    long capped() {
        return capped.get();
    }

    /** Whether one more trace fits this second; only matching requests ask, so this is off the common path. */
    private synchronized boolean room(long nowMillis) {
        long s = nowMillis / 1000;
        if (s != second) {
            second = s;
            inSecond = 0;
        }
        if (inSecond >= maxPerSecond) {
            return false;
        }
        inSecond++;
        return true;
    }

    private final Dictionary dictionary;
    private final VendorFormats formats;
    private final LongSupplier clockMillis;
    private volatile List<Condition> configured;
    private volatile List<Condition> conditions;

    Tracer(Dictionary dictionary, List<Condition> configured, LongSupplier clockMillis) {
        this(dictionary, configured, clockMillis, MAX_PER_SECOND);
    }

    Tracer(Dictionary dictionary, List<Condition> configured, LongSupplier clockMillis, int maxPerSecond) {
        this.maxPerSecond = maxPerSecond;
        this.dictionary = dictionary;
        this.formats = VendorFormats.from(dictionary);
        this.clockMillis = clockMillis;
        this.configured = List.copyOf(configured);
        this.conditions = this.configured;
    }

    /** {@code trace.users}, {@code trace.nas}, {@code trace.stations}. */
    static Tracer from(Config config, Dictionary dictionary) {
        return new Tracer(
                dictionary,
                configured(config),
                System::currentTimeMillis,
                config.integer("trace.max.per.second", MAX_PER_SECOND, 1, 10_000));
    }

    /** Takes the configured conditions of a reloaded configuration (ADR 0054); those from the API stay. */
    synchronized void reconfigure(Config config) {
        List<Condition> next = configured(config);
        List<Condition> fromApi =
                conditions().stream().filter(c -> c.until() != Long.MAX_VALUE).toList();
        configured = List.copyOf(next);
        List<Condition> all = new ArrayList<>(next);
        all.addAll(fromApi);
        conditions = List.copyOf(all);
    }

    private static List<Condition> configured(Config config) {
        List<Condition> configured = new ArrayList<>();
        for (String user : config.list("trace.users", List.of())) {
            configured.add(new Condition(Kind.USER, user.trim(), Long.MAX_VALUE));
        }
        for (String nas : config.list("trace.nas", List.of())) {
            configured.add(new Condition(Kind.NAS, nas.trim(), Long.MAX_VALUE));
        }
        for (String station : config.list("trace.stations", List.of())) {
            configured.add(new Condition(Kind.STATION, normalized(station), Long.MAX_VALUE));
        }
        return configured;
    }

    /** A trace for this request if a condition matches, else {@code null}. */
    Trace start(RadiusPacket request, NasClient nas) {
        return start(request, nas, VirtualServers.DEFAULT);
    }

    /** As above for a request on virtual server {@code virtualServer}'s ports. */
    Trace start(RadiusPacket request, NasClient nas, String virtualServer) {
        List<Condition> current = conditions;
        if (current.isEmpty()) {
            return null;
        }
        long now = clockMillis.getAsLong();
        String user = null;
        String station = null;
        for (Condition c : current) {
            if (c.until() <= now
                    || (c.virtualServer() != null && !c.virtualServer().equals(virtualServer))) {
                continue; // over, or set for another virtual server
            }
            boolean match = switch (c.kind()) {
                case NAS -> c.value().equals(nas.name());
                case USER -> {
                    if (user == null) {
                        user = request.string(USER_NAME);
                    }
                    yield c.value().equals(user);
                }
                case STATION -> {
                    if (station == null) {
                        String s = request.string(CALLING_STATION_ID);
                        station = s == null ? "" : normalized(s);
                    }
                    yield c.value().equals(station);
                }
            };
            if (match) {
                boolean overCap = !room(now);
                if (overCap && request.findAttribute(STATE) < 0) {
                    capped.incrementAndGet();
                    return null; // this second's traces are taken: a sample, not every request of a busy NAS
                }
                Trace trace = new Trace();
                trace.overCap = overCap; // with a State: perhaps a later round of a traced conversation
                trace.conditionId = c.id();
                trace.user = user != null ? user : request.string(USER_NAME);
                trace.station = request.string(CALLING_STATION_ID);
                trace.nas = nas.name();
                trace.request = attributes(
                        request.buffer(),
                        request.offset() + RadiusPacket.HEADER_LENGTH,
                        request.offset() + request.length());
                trace.note("request: " + trace.request);
                return trace;
            }
        }
        return null;
    }

    /**
     * A trace for a TACACS+ authorization (ADR 0070) if a condition matches: by its user, its device's NAS entry
     * ({@code trace.nas}) or its remote address ({@code trace.stations}); else {@code null}.
     *
     * @param request what was asked, as the trace's request: built only when a condition matches
     */
    Trace startTacacs(
            String user,
            String device,
            String remote,
            String virtualServer,
            java.util.function.Supplier<String> request) {
        List<Condition> current = conditions;
        if (current.isEmpty()) {
            return null;
        }
        long now = clockMillis.getAsLong();
        String station = remote == null ? "" : normalized(remote);
        for (Condition c : current) {
            if (c.until() <= now
                    || (c.virtualServer() != null && !c.virtualServer().equals(virtualServer))) {
                continue;
            }
            boolean match = switch (c.kind()) {
                case NAS -> c.value().equals(device);
                case USER -> c.value().equals(user);
                case STATION -> !station.isEmpty() && c.value().equals(station);
            };
            if (match) {
                if (!room(now)) {
                    capped.incrementAndGet();
                    return null;
                }
                Trace trace = new Trace();
                trace.protocol = AuthLog.TACACS;
                trace.virtualServer = virtualServer;
                trace.conditionId = c.id();
                trace.user = user;
                trace.station = remote == null || remote.isEmpty() ? null : remote;
                trace.nas = device;
                trace.request = request.get();
                trace.note("request: " + trace.request);
                return trace;
            }
        }
        return null;
    }

    /** Logs and keeps a TACACS+ authorization's trace: {@code permitted}, or not, or {@code error} (none decided). */
    void finishTacacs(Trace trace, boolean permitted, boolean error) {
        int code = error ? AccessHandler.DROP : permitted ? AccessHandler.ACCEPT : AccessHandler.REJECT;
        long micros = (System.nanoTime() - trace.started) / 1000;
        TRACE.info(
                "trace: TACACS+ authorization from device {}{} -> {} in {} µs{}",
                trace.nas,
                trace.virtualServer == null || VirtualServers.DEFAULT.equals(trace.virtualServer)
                        ? ""
                        : " of virtual server " + trace.virtualServer,
                error ? "ERROR" : permitted ? "PASS" : "FAIL",
                micros,
                trace.steps);
        Consumer<Row> s = store;
        if (s != null) {
            s.accept(row(trace, code));
        }
    }

    /** Logs the trace with the decision and the reply attributes ({@code replyLength} bytes after the header). */
    void finish(Trace trace, RadiusPacket request, NasClient nas, int code, DirectBuffer reply, int replyLength) {
        if (trace.overCap && trace.conversation == null) {
            capped.incrementAndGet(); // no round of a traced conversation: the cap holds
            return;
        }
        TRACE.info("{}", render(trace, request, nas, code, reply, replyLength));
        Consumer<Row> s = store;
        if (s != null) {
            s.accept(row(trace, code));
        }
    }

    /** The trace as it is kept, after {@link #render} filled in its last steps. */
    Row row(Trace trace, int code) {
        return new Row(
                Instant.ofEpochMilli(clockMillis.getAsLong()),
                trace.virtualServer == null ? VirtualServers.DEFAULT : trace.virtualServer,
                trace.conditionId,
                TraceText.storable(trace.user, TraceText.MAX_NAME),
                TraceText.storable(trace.station, TraceText.MAX_NAME),
                TraceText.storable(trace.nas, TraceText.MAX_NAME),
                code == AccessHandler.DROP ? "no answer" : RadiusCode.name(code),
                (System.nanoTime() - trace.started) / 1000,
                TraceText.storable(trace.request, TraceText.MAX_TEXT),
                TraceText.stepsJson(trace.stages),
                TraceText.storable(trace.reply, TraceText.MAX_TEXT),
                trace.conversation,
                trace.round,
                trace.protocol);
    }

    String render(Trace trace, RadiusPacket request, NasClient nas, int code, DirectBuffer reply, int replyLength) {
        if (code != AccessHandler.ACCEPT && code != AccessHandler.CHALLENGE && !trace.reason) {
            trace.note(code == AccessHandler.DROP ? "no answer" : "credentials or method rejected");
        }
        if (code != AccessHandler.DROP && replyLength > 0 && !AuthLog.TACACS.equals(trace.protocol)) {
            trace.reply = attributes(reply, RadiusPacket.HEADER_LENGTH, RadiusPacket.HEADER_LENGTH + replyLength);
            trace.note("reply: " + trace.reply);
        }
        long micros = (System.nanoTime() - trace.started) / 1000;
        return "trace: Access-Request id " + request.identifier() + " from NAS " + nas.name()
                + (trace.virtualServer == null || VirtualServers.DEFAULT.equals(trace.virtualServer)
                        ? ""
                        : " of virtual server " + trace.virtualServer)
                + " -> "
                + (code == AccessHandler.DROP ? "no answer" : RadiusCode.name(code)) + " in " + micros + " µs"
                + trace.steps;
    }

    /** The attributes between two offsets, by name, secrets hidden. */
    String attributes(DirectBuffer buffer, int start, int end) {
        return TraceText.attributes(dictionary, formats, buffer, start, end);
    }

    /**
     * {@code POST /trace?user=|nas=|station=<value>&for=<duration>} adds a condition (default 15 minutes, at most a
     * day), {@code GET /trace} lists them, {@code DELETE /trace} removes those from the API. Bearer token.
     */
    HttpHandler api(String token) {
        if (token.length() < 16) {
            throw new ConfigException("trace.api.token: at least 16 characters");
        }
        return api(ApiTokens.single(token));
    }

    /**
     * As above with {@code trace.api.token} and each virtual server's own (ADR 0074, V4c): a virtual server's token
     * sets conditions that match only requests on its ports, and sees and removes only those.
     */
    HttpHandler api(ApiTokens tokens) {
        return new TraceApi(this, tokens);
    }

    /** Traces a second this server keeps at most. */
    int maxPerSecond() {
        return maxPerSecond;
    }

    static String normalized(String station) {
        return station.trim().toLowerCase(Locale.ROOT).replaceAll("[^0-9a-z]", "");
    }

    // ---- conditions from the API --------------------------------------------------------------------------------

    List<Condition> conditions() {
        long now = clockMillis.getAsLong();
        return conditions.stream().filter(c -> c.until() > now).toList();
    }

    synchronized void add(Kind kind, String value, Duration duration) {
        add(kind, value, duration, null);
    }

    /** As above, limited to virtual server {@code virtualServer} ({@code null}: any). */
    synchronized void add(Kind kind, String value, Duration duration, String virtualServer) {
        add(kind, value, duration, virtualServer, null, null);
    }

    /** As above, saying who asked for it and why; returns its id. */
    synchronized String add(
            Kind kind, String value, Duration duration, String virtualServer, String by, String reason) {
        long now = clockMillis.getAsLong();
        List<Condition> next = new ArrayList<>(conditions());
        String id = "t" + Long.toString(now, 36) + Long.toString(ids.incrementAndGet(), 36);
        next.add(new Condition(
                kind,
                kind == Kind.STATION ? normalized(value) : value.trim(),
                now + duration.toMillis(),
                virtualServer,
                id,
                blankToNull(by),
                blankToNull(reason)));
        conditions = List.copyOf(next);
        TRACE.info(
                "trace: {} {} {} for {}{}{}",
                id,
                kind.name().toLowerCase(Locale.ROOT),
                value,
                duration,
                virtualServer == null ? "" : " on virtual server " + virtualServer,
                by == null || by.isBlank() ? "" : ", asked by " + by.trim());
        return id;
    }

    private static String blankToNull(String s) {
        return s == null || s.isBlank()
                ? null
                : s.trim().length() > 200 ? s.trim().substring(0, 200) : s.trim();
    }

    /**
     * Drops the condition {@code id}, if {@code virtualServer} ({@code null}: any) may: a virtual server's token only
     * its own. {@code false} when there is no such condition for it.
     */
    synchronized boolean remove(String id, String virtualServer) {
        List<Condition> next = new ArrayList<>(conditions);
        boolean removed = next.removeIf(
                c -> id.equals(c.id()) && (virtualServer == null || virtualServer.equals(c.virtualServer())));
        if (removed) {
            conditions = List.copyOf(next);
            TRACE.info("trace: condition {} removed", id);
        }
        return removed;
    }

    /** Drops the conditions from the API; the configured ones stay. */
    synchronized void clear() {
        conditions = configured;
        TRACE.info("trace: conditions from the API removed");
    }

    /** Drops the conditions virtual server {@code virtualServer}'s token set; every other stays. */
    synchronized void clear(String virtualServer) {
        conditions = List.copyOf(conditions.stream()
                .filter(c -> !virtualServer.equals(c.virtualServer()))
                .toList());
        TRACE.info("trace: conditions of virtual server {} removed", virtualServer);
    }

    /** The conditions a scope sees: all, or a virtual server's own. */
    List<Condition> conditions(ApiTokens.Scope scope) {
        return scope.unrestricted()
                ? conditions()
                : conditions().stream()
                        .filter(c -> scope.virtualServer().equals(c.virtualServer()))
                        .toList();
    }
}

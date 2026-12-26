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
import io.radiusward.common.management.JsonWriter;
import io.radiusward.radius.codec.AttributeCursor;
import io.radiusward.radius.codec.AttributeText;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.codec.VendorFormats;
import io.radiusward.radius.dictionary.AttributeDef;
import io.radiusward.radius.dictionary.Dictionary;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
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

    /** {@code until} in clock milliseconds; {@code Long.MAX_VALUE} for configured ones. */
    /**
     * What to trace, until when; {@code virtualServer} limits it to requests on that virtual server's ports (set with
     * its own token, ADR 0074 V4c), {@code null} for any.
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
            if (kept > MAX_STEPS_TEXT) {
                return; // the note below says so already
            }
            String text = storable(step, MAX_TEXT);
            kept += text.length();
            stages.add(new String[] {stage, text});
            if (kept > MAX_STEPS_TEXT) {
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

    private static final java.util.concurrent.atomic.AtomicLong CONVERSATIONS =
            new java.util.concurrent.atomic.AtomicLong();

    /** A new id for an EAP conversation's traces: unique on this server, short enough to read. */
    static String conversationId(long nowMillis) {
        return "e" + Long.toString(nowMillis, 36) + Long.toString(CONVERSATIONS.incrementAndGet(), 36);
    }

    /** The steps of {@code stages} as the JSON a row keeps. */
    static String stepsJson(List<String[]> stages) {
        JsonWriter steps = new JsonWriter().array("steps");
        for (String[] st : stages) {
            steps.object().field("stage", st[0]).field("text", st[1]).end();
        }
        String json = steps.end().finish();
        return json.substring(json.indexOf('['), json.lastIndexOf(']') + 1);
    }

    /** Characters of one kept value (a request's or reply's attributes, one step), more are cut. */
    static final int MAX_TEXT = 4_096;

    /** Characters of a kept trace's steps together. */
    static final int MAX_STEPS_TEXT = 16_384;

    /** Characters of a kept name (user, station, NAS). */
    static final int MAX_NAME = 256;

    /**
     * {@code text} as PostgreSQL keeps it: a NUL (which no {@code text} or {@code jsonb} value may hold, and which would
     * fail the whole batch of traces) becomes U+FFFD, and more than {@code max} characters are cut, saying how many.
     */
    static String storable(String text, int max) {
        if (text == null) {
            return null;
        }
        String clean = text.indexOf('\0') < 0 ? text : text.replace('\0', '\uFFFD');
        if (clean.length() <= max) {
            return clean;
        }
        return clean.substring(0, max) + "… (" + clean.length() + " characters)";
    }

    /** Words after which a TACACS+ command names a secret: {@code enable secret 5 …}, {@code snmp-server community …}. */
    private static final java.util.Set<String> SECRET_WORDS = java.util.Set.of(
            "secret",
            "password",
            "key",
            "key-string",
            "community",
            "auth",
            "priv",
            "pre-shared-key",
            "authentication-key",
            "md5",
            "passphrase");

    /** Words between such a word and its secret: an encryption type or an algorithm. */
    private static final java.util.Set<String> SECRET_KINDS = java.util.Set.of(
            "0",
            "5",
            "6",
            "7",
            "8",
            "9",
            "md5",
            "sha",
            "sha256",
            "sha384",
            "sha512",
            "aes",
            "des",
            "3des",
            "128",
            "192",
            "256",
            "encrypted",
            "hidden",
            "plain",
            "cleartext");

    /**
     * A TACACS+ command line with the secrets it carries hidden: the word after {@code secret}, {@code password}, {@code
     * key}, {@code community} and the like (past an encryption type or algorithm) is {@code <hidden>}. Traces never keep
     * secrets; the rules match the command as the device sent it.
     */
    static String withoutSecrets(String commandLine) {
        String[] words = commandLine.split(" ", -1);
        boolean hideNext = false;
        for (int i = 0; i < words.length; i++) {
            String w = words[i].toLowerCase(Locale.ROOT);
            if (hideNext && !w.isEmpty() && !SECRET_KINDS.contains(w)) {
                words[i] = "<hidden>";
                hideNext = false;
            } else if (SECRET_WORDS.contains(w)) {
                hideNext = true;
            }
        }
        return String.join(" ", words);
    }

    /** Traces a second this server keeps at most ({@code trace.max.per.second}): a broad condition traces a sample. */
    static final int MAX_PER_SECOND = 50;

    private final int maxPerSecond;
    private long second;
    private int inSecond;
    private final java.util.concurrent.atomic.AtomicLong capped = new java.util.concurrent.atomic.AtomicLong();
    private final java.util.concurrent.atomic.AtomicLong ids = new java.util.concurrent.atomic.AtomicLong();
    private volatile java.util.function.Consumer<Row> store;

    /** Where finished traces are kept besides the log line: the authentication log's database (ADR 0052, amended). */
    void store(java.util.function.Consumer<Row> store) {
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
        java.util.function.Consumer<Row> s = store;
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
        java.util.function.Consumer<Row> s = store;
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
                storable(trace.user, MAX_NAME),
                storable(trace.station, MAX_NAME),
                storable(trace.nas, MAX_NAME),
                code == AccessHandler.DROP ? "no answer" : RadiusCode.name(code),
                (System.nanoTime() - trace.started) / 1000,
                storable(trace.request, MAX_TEXT),
                stepsJson(trace.stages),
                storable(trace.reply, MAX_TEXT),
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

    private static String normalized(String station) {
        return station.trim().toLowerCase(Locale.ROOT).replaceAll("[^0-9a-z]", "");
    }

    /** The attributes between two offsets, by name, secrets hidden. */
    String attributes(DirectBuffer buffer, int start, int end) {
        StringBuilder out = new StringBuilder();
        AttributeCursor cursor = new AttributeCursor(formats).wrap(buffer, start, end);
        while (cursor.next()) {
            AttributeDef def = AttributeText.definition(dictionary, cursor);
            String name = AttributeText.name(def, cursor);
            if (!out.isEmpty()) {
                out.append(", ");
            }
            out.append(name).append(" = ");
            if (secret(def, name)) {
                out.append("<").append(cursor.valueLength()).append(" bytes>");
            } else if (def == null) {
                out.append("0x")
                        .append(io.radiusward.radius.codec.AttributeValues.hex(
                                cursor.buffer(), cursor.valueOffset(), cursor.valueLength()));
            } else {
                out.append(AttributeText.decode(def, cursor.buffer(), cursor.valueOffset(), cursor.valueLength()));
            }
        }
        return out.toString();
    }

    /**
     * Whether a value stays out of traces, judged by the dictionary name without a vendor's prefix: passwords, keys,
     * everything of CHAP, MS-CHAP and MPPE (the dictionaries name Microsoft's {@code CHAP-Challenge} and {@code
     * CHAP2-Response}: with the challenge, a response is enough to guess the password offline), EAP and
     * Message-Authenticator.
     */
    static boolean secret(AttributeDef def, String name) {
        String n = (def != null ? def.name() : name).toLowerCase(Locale.ROOT);
        return (def != null && def.encrypt() != null)
                || n.contains("password")
                || n.contains("chap")
                || n.contains("mppe")
                || n.equals("eap-message")
                || n.equals("message-authenticator")
                || n.contains("key");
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
    private List<Condition> conditions(ApiTokens.Scope scope) {
        return scope.unrestricted()
                ? conditions()
                : conditions().stream()
                        .filter(c -> scope.virtualServer().equals(c.virtualServer()))
                        .toList();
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
        return exchange -> {
            ApiTokens.Scope scope = tokens.scope(exchange);
            if (scope == null) {
                HttpJson.error(exchange, 401, "missing or wrong bearer token");
                return;
            }
            switch (exchange.getRequestMethod()) {
                case "GET" -> HttpJson.respond(exchange, 200, json(conditions(scope)));
                case "DELETE" -> {
                    String path = exchange.getRequestURI().getPath();
                    if (path.startsWith("/trace/") && path.length() > "/trace/".length()) { // one condition
                        if (remove(
                                path.substring("/trace/".length()),
                                scope.unrestricted() ? null : scope.virtualServer())) {
                            HttpJson.respond(exchange, 200, json(conditions(scope)));
                        } else {
                            HttpJson.error(exchange, 404, "no such trace condition");
                        }
                        return;
                    }
                    if (scope.unrestricted()) {
                        clear();
                    } else {
                        clear(scope.virtualServer());
                    }
                    HttpJson.respond(exchange, 200, json(conditions(scope)));
                }
                case "POST" -> {
                    Map<String, String> q =
                            HttpJson.query(exchange.getRequestURI().getRawQuery());
                    Duration duration;
                    try {
                        duration = q.containsKey("for")
                                ? Config.of(Map.of("for", q.get("for"))).duration("for")
                                : Duration.ofMinutes(15);
                    } catch (RuntimeException e) {
                        HttpJson.error(exchange, 400, "for: a duration such as 10m");
                        return;
                    }
                    if (duration.isNegative() || duration.isZero() || duration.compareTo(MAX_FOR) > 0) {
                        HttpJson.error(exchange, 400, "for: up to 24h");
                        return;
                    }
                    Kind kind = q.containsKey("user")
                            ? Kind.USER
                            : q.containsKey("nas") ? Kind.NAS : q.containsKey("station") ? Kind.STATION : null;
                    if (kind == null) {
                        HttpJson.error(exchange, 400, "user=, nas= or station=");
                        return;
                    }
                    add(
                            kind,
                            q.get(kind.name().toLowerCase(Locale.ROOT)),
                            duration,
                            scope.virtualServer(),
                            q.get("by"),
                            q.get("reason"));
                    HttpJson.respond(exchange, 200, json(conditions(scope)));
                }
                default -> HttpJson.error(exchange, 405, "GET, POST or DELETE");
            }
        };
    }

    private String json(List<Condition> list) {
        JsonWriter json = new JsonWriter()
                .field("maxPerSecond", maxPerSecond)
                .field("capped", capped.get())
                .array("conditions");
        for (Condition c : list) {
            json.object();
            if (c.id() != null) {
                json.field("id", c.id());
            }
            if (c.by() != null) {
                json.field("by", c.by());
            }
            if (c.reason() != null) {
                json.field("reason", c.reason());
            }
            if (c.virtualServer() != null) {
                json.field("virtualServer", c.virtualServer());
            }
            json.field(c.kind().name().toLowerCase(Locale.ROOT), c.value())
                    .field(
                            "until",
                            c.until() == Long.MAX_VALUE
                                    ? "configured"
                                    : Instant.ofEpochMilli(c.until()).toString())
                    .end();
        }
        return json.finish();
    }
}

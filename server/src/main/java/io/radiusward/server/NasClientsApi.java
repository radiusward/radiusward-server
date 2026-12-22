/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import io.radiusward.common.config.Config;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code /nas-clients} on the management port (ADR 0075), with {@code config.api.token}: every NAS entry this RADIUS
 * server runs — the file's, the configuration database's, and the virtual servers' catch-alls — with its virtual server
 * and settings, never a secret (only the names of those set); with the configuration database also the writes: create,
 * replace with {@code If-Match}, delete. A virtual server's own token reads its own entries and writes nothing.
 */
final class NasClientsApi implements HttpHandler {

    private static final String PATH = "/nas-clients";
    private static final Pattern ONE = Pattern.compile(PATH + "/([A-Za-z0-9][A-Za-z0-9_-]{0,62})");

    private static final Pattern DEVICES = Pattern.compile(PATH + "/([A-Za-z0-9][A-Za-z0-9_-]{0,62})/devices/?");

    private static final Pattern DEVICE =
            Pattern.compile(PATH + "/([A-Za-z0-9][A-Za-z0-9_-]{0,62})/devices/([0-9A-Fa-f:.-]{12,17})");

    private static final org.apache.logging.log4j.Logger LOG =
            org.apache.logging.log4j.LogManager.getLogger(NasClientsApi.class);

    /** The longest name of a device, in characters. */
    static final int DEVICE_NAME_MAX = 64;

    private final ApiTokens tokens;
    private final RadiusServer server;

    NasClientsApi(ApiTokens tokens, RadiusServer server) {
        this.tokens = tokens;
        this.server = server;
    }

    /** On its own thread: it may wait on the configuration database ({@link JsonApi#onOwnThread}). */
    private final com.sun.net.httpserver.HttpHandler own = JsonApi.onOwnThread("nas-clients-api", this::answer);

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        own.handle(exchange);
    }

    /** One NAS entry as the API shows it. */
    record Entry(
            String name,
            String source,
            String virtualServer,
            SortedMap<String, String> settings,
            Set<String> secrets,
            long version,
            String refused) {}

    private void answer(HttpExchange exchange) throws IOException {
        ApiTokens.Scope scope = tokens.scope(exchange);
        if (scope == null) {
            HttpJson.error(exchange, 401, "missing or wrong bearer token");
            return;
        }
        String path = exchange.getRequestURI().getPath();
        String method = exchange.getRequestMethod();
        if (!method.equals("GET")) {
            writes(exchange, scope, path, method);
            return;
        }
        if (path.equals(PATH + "/_unknown")) { // no entry's name starts with _
            unknown(exchange, scope);
            return;
        }
        Map<String, Entry> all = entries();
        NasActivity activity = server.virtualServerStats() == null
                ? null
                : server.virtualServerStats().nas();
        Map<String, NasActivity.Snapshot> totals = null;
        if (activity != null) {
            activity.keepOnly(all.keySet()); // entries a reload removed are forgotten
            totals = totals(activity);
        }
        if (path.equals(PATH) || path.equals(PATH + "/")) {
            String only = query(exchange, "virtual-server");
            JsonWriter json = new JsonWriter().array("nasClients");
            for (Entry e : all.values()) {
                if (scope.reaches(e.virtualServer()) && (only == null || only.equals(e.virtualServer()))) {
                    write(json.object(), e, totals);
                    json.end();
                }
            }
            HttpJson.respond(exchange, 200, json.finish());
            return;
        }
        Matcher devices = DEVICES.matcher(path);
        if (devices.matches()) {
            Entry e = all.get(devices.group(1));
            if (e == null || !scope.reaches(e.virtualServer())) {
                HttpJson.error(exchange, 404, "no such NAS entry");
                return;
            }
            devices(exchange, e.name(), e.virtualServer(), query(exchange, "q"), query(exchange, "state"));
            return;
        }
        Matcher one = ONE.matcher(path);
        Entry e = one.matches() ? all.get(one.group(1)) : null;
        if (e == null || !scope.reaches(e.virtualServer())) { // another virtual server's is as unknown as none
            HttpJson.error(exchange, 404, "no such NAS entry");
            return;
        }
        if (e.version() >= 0) {
            exchange.getResponseHeaders().set("ETag", "\"" + e.version() + "\"");
        }
        JsonWriter json = new JsonWriter();
        write(json, e, totals);
        HttpJson.respond(exchange, 200, json.finish());
    }

    /**
     * Every server's counts by entry: this server's live, the others' as they last wrote them to the configuration
     * database (within {@code config.sql.activity}). Without a database, or when it cannot be read, this server's.
     */
    private Map<String, NasActivity.Snapshot> totals(NasActivity activity) {
        int self = server.config().serverId();
        java.util.List<NasActivityRows.Activity> rows = new java.util.ArrayList<>(activity.rows(self));
        ConfigDatabase db = server.configDatabase();
        if (db != null) {
            try {
                db.activityRows().stream().filter(r -> r.serverId() != self).forEach(rows::add);
            } catch (java.sql.SQLException ex) {
                // the others' counts are missing this time; this server's are still right
            }
        }
        return NasActivityRows.total(rows);
    }

    /**
     * The devices seen behind entry {@code name} (ADR 0077), the latest first, over every server: this server's live,
     * the others' as they last wrote them. {@code q} finds a MAC by part of it, in any notation. During a rotation each
     * device heard from since has the secret its last request came with; {@code 409} for an entry that does not tell
     * its devices apart by MAC.
     */
    private void devices(HttpExchange exchange, String name, String virtualServer, String q, String state)
            throws IOException {
        if (state != null
                && !state.isEmpty()
                && !java.util.Set.of("registered", "new", "blocked", "silent").contains(state)) {
            HttpJson.error(exchange, 400, "state: registered, new, blocked or silent");
            return; // not an empty list, which would read as "none in that state"
        }
        NasClient running = byMac(exchange, name);
        if (running == null) {
            return;
        }
        NasActivity activity = server.virtualServerStats() == null
                ? null
                : server.virtualServerStats().nas();
        int self = server.config().serverId();
        java.util.List<NasDevices.Row> rows = new java.util.ArrayList<>();
        if (activity != null) {
            activity.devices().rows(self).stream()
                    .filter(r -> r.nas().equals(name))
                    .forEach(rows::add);
        }
        ConfigDatabase db = server.configDatabase();
        if (db != null) {
            try {
                db.deviceRows(name).stream().filter(r -> r.serverId() != self).forEach(rows::add);
            } catch (java.sql.SQLException ex) {
                // the others' are missing this time; this server's are listed
            }
        }
        Map<String, Long> guests = null; // open sessions by device, from the sink's database (D3)
        String guestsProblem = null;
        DeviceGuests sessions = DeviceGuests.from(server.running());
        if (sessions == null) {
            guestsProblem = "not counted: server.sessions.sql.url names no database with the sessions";
        } else {
            try {
                guests = sessions.open(virtualServer);
            } catch (java.sql.SQLException ex) {
                guestsProblem = "not counted: the sessions' database cannot be read: " + ex.getMessage();
            }
        }
        Map<String, NasDevices.Registration> registered = new java.util.TreeMap<>();
        registrations(name).forEach(r -> registered.put(r.mac(), r));
        String needle = q == null || !q.trim().matches("[0-9A-Fa-f:.-]+") // only a MAC's characters: part of one
                ? ""
                : q.toLowerCase(java.util.Locale.ROOT).replaceAll("[^0-9a-f]", "");
        String nameNeedle =
                q == null ? "" : q.toLowerCase(java.util.Locale.ROOT).trim();
        String only = state == null ? "" : state;
        long silentBefore = System.currentTimeMillis() - 3_600_000L;
        NasClient.PreviousSecret rotation = running.previous();
        Map<String, Long> counts =
                new java.util.TreeMap<>(Map.of("registered", 0L, "new", 0L, "blocked", 0L, "silent", 0L));
        List<NasDevices.Device> seen = NasDevices.total(name, rows);
        java.util.Set<String> listed = new java.util.HashSet<>();
        JsonWriter json = new JsonWriter()
                .field("nas", name)
                .field("unknown", server.registry().refusesUnknownDevices(running) ? "refuse" : "allow")
                .array("devices");
        for (NasDevices.Device d : seen) {
            listed.add(d.mac());
            NasDevices.Registration r = registered.get(d.mac());
            String s = r == null ? "new" : r.state();
            boolean silent = d.lastSeen().toEpochMilli() < silentBefore;
            counts.merge(s, 1L, Long::sum);
            if (silent) {
                counts.merge("silent", 1L, Long::sum);
            }
            if (!matches(d.mac(), r, needle, nameNeedle)
                    || !only.isEmpty() && !only.equals(s) && !(only.equals("silent") && silent)) {
                continue;
            }
            json.object()
                    .field("mac", NasDevices.colons(d.mac()))
                    .field("state", s)
                    .field("name", r == null ? "" : r.name())
                    .field("firstSeen", d.firstSeen().toString())
                    .field("lastSeen", d.lastSeen().toString())
                    .field("lastFrom", d.lastFrom())
                    .field("access", d.access())
                    .field("accounting", d.accounting())
                    .field("accepted", d.accepted())
                    .field("rejected", d.rejected())
                    .field("refused", d.refused());
            if (guests != null) {
                json.field("guests", guests.getOrDefault(d.mac(), 0L));
            }
            if (rotation != null && d.lastSeen().toEpochMilli() >= rotation.sinceMillis()) {
                json.field("secret", d.secret()); // heard from since the rotation: which secret it sends
            }
            json.end();
        }
        for (NasDevices.Registration r : registered.values()) { // registered or blocked, never heard from
            if (listed.contains(r.mac())) {
                continue;
            }
            counts.merge(r.state(), 1L, Long::sum);
            if (!matches(r.mac(), r, needle, nameNeedle) || !only.isEmpty() && !only.equals(r.state())) {
                continue;
            }
            json.object()
                    .field("mac", NasDevices.colons(r.mac()))
                    .field("state", r.state())
                    .field("name", r.name());
            if (guests != null && guests.containsKey(r.mac())) {
                json.field("guests", guests.get(r.mac())); // sessions open, though this server has not heard it
            }
            json.end();
        }
        json.end();
        if (guestsProblem != null) {
            json.field("guestsProblem", guestsProblem);
        }
        json.object("counts");
        counts.forEach(json::field);
        json.end();
        json.field("max", activity == null ? 0 : activity.devices().max())
                .field("notListed", activity == null ? 0 : activity.devices().notListed(name));
        if (rotation != null) {
            json.object("rotation")
                    .field(
                            "since",
                            java.time.Instant.ofEpochMilli(rotation.sinceMillis())
                                    .toString())
                    .field(
                            "until",
                            java.time.Instant.ofEpochMilli(rotation.untilMillis())
                                    .toString())
                    .end();
        }
        HttpJson.respond(exchange, 200, json.finish());
    }

    private static boolean matches(String mac, NasDevices.Registration r, String needle, String nameNeedle) {
        if (nameNeedle.isEmpty()) {
            return true;
        }
        return (!needle.isEmpty() && mac.contains(needle))
                || (r != null && r.name().toLowerCase(java.util.Locale.ROOT).contains(nameNeedle));
    }

    /** The registrations of entry {@code name}: the database's, or this server's last read when it cannot be read. */
    private List<NasDevices.Registration> registrations(String name) {
        ConfigDatabase db = server.configDatabase();
        List<NasDevices.Registration> all = null;
        if (db != null && db.store() != null) {
            try {
                all = db.store().registrations();
            } catch (java.sql.SQLException e) {
                // the last ones read
            }
        }
        if (all == null) {
            NasActivity activity = server.virtualServerStats() == null
                    ? null
                    : server.virtualServerStats().nas();
            all = activity == null ? List.of() : activity.devices().registrations();
        }
        return all.stream().filter(r -> r.nas().equals(name)).toList();
    }

    /** The running entry {@code name} when it tells its devices apart by MAC; else answers {@code 409}. */
    private NasClient byMac(HttpExchange exchange, String name) throws IOException {
        NasClient running = server.registry().clients().stream()
                .filter(c -> c.name().equals(name))
                .findFirst()
                .orElse(null);
        if (running == null || !running.identifiesByMac()) {
            HttpJson.error(
                    exchange,
                    409,
                    name + " does not tell its devices apart by MAC: its identity has no called-station-id");
            return null;
        }
        return running;
    }

    /** A MAC in any notation as 12 lower-case hex digits; {@code null} when it is not one. */
    static String mac(String any) {
        if (any == null) {
            return null;
        }
        String digits = any.toLowerCase(java.util.Locale.ROOT).replaceAll("[-:.]", "");
        return digits.matches("[0-9a-f]{12}") ? digits : null;
    }

    /**
     * Registers or blocks devices behind entry {@code name} (ADR 0077, D2): {@code PUT .../devices/{mac}} with {@code
     * {"name": …, "state": "registered" | "blocked"}}, {@code POST .../devices} with {@code {"devices": [{"mac": …,
     * "name": …, "state": …}}} by MAC (an import, in one transaction), {@code DELETE .../devices/{mac}}. Applied on this
     * server at once, on the others at their next poll.
     */
    private void deviceWrites(HttpExchange exchange, ConfigDatabase database, String name, String mac, String method)
            throws IOException, ConfigWrites.Refused {
        if (byMac(exchange, name) == null) {
            return;
        }
        ConfigStore store = database.store();
        if (store == null) {
            HttpJson.error(exchange, 409, "no configuration database keeps devices");
            return;
        }
        String by = "config.api.token";
        try {
            if (method.equals("DELETE") && mac != null) {
                String m = mac(mac);
                if (m == null || !store.unregister(name, m)) {
                    HttpJson.error(exchange, 404, "no such device registered or blocked");
                    return;
                }
                LOG.info("device {} of NAS entry {} unregistered by {}", NasDevices.colons(m), name, by);
                database.refreshDevices();
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
                return;
            }
            List<NasDevices.Registration> rows = new java.util.ArrayList<>();
            List<ConfigWrites.Problem> problems = new java.util.ArrayList<>();
            Map<String, Object> body = JsonApi.body(exchange);
            if (method.equals("PUT") && mac != null) {
                rows.add(registration(name, mac(mac), body, "", problems, by));
            } else if (method.equals("POST") && mac == null) {
                if (!(body.get("devices") instanceof Map<?, ?> byMac) || byMac.isEmpty()) {
                    throw new ConfigWrites.Refused(
                            422,
                            List.of(new ConfigWrites.Problem(
                                    "devices", "an object of devices by MAC, each {\"name\": …, \"state\": …}")));
                }
                for (Map.Entry<?, ?> one : byMac.entrySet()) {
                    String key = String.valueOf(one.getKey());
                    if (!(one.getValue() instanceof Map<?, ?> fields)) {
                        problems.add(new ConfigWrites.Problem("devices." + key, "an object"));
                        continue;
                    }
                    @SuppressWarnings("unchecked")
                    Map<String, Object> d = (Map<String, Object>) fields;
                    rows.add(registration(name, mac(key), d, "devices." + key + ".", problems, by));
                }
            } else {
                HttpJson.error(exchange, 405, "not a request of " + PATH + "/" + name + "/devices");
                return;
            }
            if (!problems.isEmpty()) {
                throw new ConfigWrites.Refused(422, problems);
            }
            java.util.Set<String> macs = new java.util.HashSet<>();
            for (NasDevices.Registration r : rows) {
                if (!macs.add(r.mac())) {
                    throw new ConfigWrites.Refused(
                            422, List.of(new ConfigWrites.Problem("devices", NasDevices.colons(r.mac()) + " twice")));
                }
            }
            store.register(rows);
            LOG.info("{} device(s) of NAS entry {} registered or blocked by {}", rows.size(), name, by);
            database.refreshDevices();
            JsonWriter json = new JsonWriter().field("nas", name).array("devices");
            for (NasDevices.Registration r : rows) {
                json.object()
                        .field("mac", NasDevices.colons(r.mac()))
                        .field("state", r.state())
                        .field("name", r.name())
                        .end();
            }
            json.end();
            HttpJson.respond(exchange, 200, json.finish());
        } catch (java.sql.SQLException e) {
            HttpJson.error(exchange, 503, "the configuration database cannot be written: " + e.getMessage());
        }
    }

    /** One device to register or block, its problems added to {@code problems} under {@code field}. */
    private static NasDevices.Registration registration(
            String nas,
            String mac,
            Map<String, Object> d,
            String field,
            List<ConfigWrites.Problem> problems,
            String by) {
        if (mac == null) {
            problems.add(new ConfigWrites.Problem(field + "mac", "a MAC address: 12 hex digits, separated or not"));
        }
        Object n = d.getOrDefault("name", "");
        // control characters refused wherever they are, before the spaces around the name are taken off
        String name = n instanceof String s && s.chars().noneMatch(Character::isISOControl) ? s.strip() : null;
        if (name == null || name.length() > DEVICE_NAME_MAX) {
            problems.add(new ConfigWrites.Problem(
                    field + "name",
                    "a name of at most " + DEVICE_NAME_MAX + " characters, without control characters"));
        }
        Object s = d.getOrDefault("state", NasDevices.Registration.REGISTERED);
        if (!NasDevices.Registration.REGISTERED.equals(s) && !NasDevices.Registration.BLOCKED.equals(s)) {
            problems.add(new ConfigWrites.Problem(field + "state", "registered or blocked"));
        }
        return new NasDevices.Registration(nas, mac, name == null ? "" : name, String.valueOf(s), null, by);
    }

    /**
     * The recent senders that are no NAS entry of the virtual server they sent to, the latest first: refused, nothing
     * answered (RFC 2865). Each with its address, virtual server, request kind, count, last time and NAS-Identifier.
     */
    private void unknown(HttpExchange exchange, ApiTokens.Scope scope) throws IOException {
        JsonWriter json = new JsonWriter().array("unknown");
        NasActivity activity = server.virtualServerStats() == null
                ? null
                : server.virtualServerStats().nas();
        long ipv6 = 0;
        if (activity != null) {
            int self = server.config().serverId();
            java.util.List<NasActivityRows.Unknown> rows = new java.util.ArrayList<>(activity.unknownRows(self, i -> {
                VirtualServers.VirtualServer v = server.virtualServers().byIndex(i);
                return v == null ? null : v.name();
            }));
            ConfigDatabase db = server.configDatabase();
            if (db != null) {
                try {
                    db.unknownSenderRows().stream()
                            .filter(r -> r.serverId() != self)
                            .forEach(rows::add);
                } catch (java.sql.SQLException ex) {
                    // the others' are missing this time; this server's are listed
                }
            }
            for (NasActivity.Unknown u : NasActivityRows.unknownTotal(rows)) {
                if (u.virtualServer().isEmpty() || !scope.reaches(u.virtualServer())) {
                    continue;
                }
                json.object()
                        .field("address", u.address())
                        .field("virtualServer", u.virtualServer())
                        .field("kind", u.kind())
                        .field("requests", u.requests())
                        .field(
                                "lastSeen",
                                java.time.Instant.ofEpochMilli(u.lastMillis()).toString())
                        .field("nasIdentifier", u.nasIdentifier())
                        .end();
            }
            ipv6 = scope.unrestricted() ? activity.unknown6() : 0;
        }
        json.end().field("unknownIpv6", ipv6);
        HttpJson.respond(exchange, 200, json.finish());
    }

    /**
     * Every entry by name: those running (from the settings the server runs) and the database's rows stored but not in
     * use, with why. Sources: {@code file}, {@code database}, {@code catch-all} (a virtual server's, ADR 0074 V6b).
     */
    private Map<String, Entry> entries() {
        Map<String, Entry> out = new TreeMap<>();
        ConfigDatabase db = server.configDatabase();
        Set<String> fromDb = db == null ? Set.of() : db.nasNames();
        Set<String> catchAlls = new TreeSet<>();
        if (db != null) {
            for (String v : db.names()) {
                catchAlls.add(ConfigRowProperties.catchAllEntry(v));
            }
        }
        Config running = server.running();
        if (running != null) {
            for (String name : running.names("nas")) {
                if (name.equals("dynamic")) {
                    continue; // nas.dynamic.* is a look-up, not an entry (ADR 0046)
                }
                SortedMap<String, String> settings = new TreeMap<>();
                Set<String> secrets = new TreeSet<>();
                running.subset("nas." + name).forEach((k, v) -> {
                    if (ConfigRowProperties.secretSetting(k)) {
                        secrets.add(k);
                    } else {
                        settings.put(k, v);
                    }
                });
                String source = fromDb.contains(name) ? "database" : catchAlls.contains(name) ? "catch-all" : "file";
                ConfigRow row = source.equals("database") ? db.nasRow(name) : null;
                out.put(
                        name,
                        new Entry(
                                name,
                                source,
                                settings.getOrDefault("virtual-server", VirtualServers.DEFAULT),
                                settings,
                                secrets,
                                row == null ? -1 : row.version(),
                                row == null ? null : db.nasRefusal(name)));
            }
        }
        if (db != null) {
            for (ConfigRow r : db.nasRows()) {
                Entry running1 = out.get(r.name());
                if (running1 != null && running1.source().equals("database") && running1.version() == r.version()) {
                    continue;
                }
                if (running1 != null && running1.source().equals("file")) {
                    continue; // the file's is used; the row's refusal says so in /state
                }
                String why = db.nasRefusal(r.name());
                // stored, not (or only an older version) in use: shown as stored, with why
                out.put(
                        r.name(),
                        new Entry(
                                r.name(),
                                "database",
                                r.settings().getOrDefault("virtual-server", VirtualServers.DEFAULT),
                                new TreeMap<>(r.settings()),
                                new TreeSet<>(r.secrets().keySet()),
                                r.version(),
                                why == null ? "stored; not applied on this server yet" : why));
            }
        }
        return out;
    }

    private static void write(JsonWriter json, Entry e, Map<String, NasActivity.Snapshot> totals) {
        json.field("name", e.name()).field("source", e.source()).field("virtualServer", e.virtualServer());
        if (e.version() >= 0) {
            json.field("version", e.version());
        }
        json.field("applied", e.refused() == null);
        if (e.refused() != null) {
            json.field("refused", e.refused());
        }
        json.fields("settings", e.settings());
        json.array("secrets");
        e.secrets().forEach(json::value);
        json.end();
        if (totals != null) { // every server's, since each first counted it (ADR 0075)
            NasActivity.Snapshot a = totals.getOrDefault(e.name(), NasActivity.Snapshot.NONE);
            json.object("activity")
                    .field("access", a.access())
                    .field("accounting", a.accounting())
                    .field("accepted", a.accepted())
                    .field("rejected", a.rejected());
            if (a.lastMillis() > 0) {
                json.field(
                        "lastSeen",
                        java.time.Instant.ofEpochMilli(a.lastMillis()).toString());
            }
            if (!a.lastFrom().isEmpty()) {
                json.field("lastFrom", a.lastFrom());
            }
            json.end();
        }
    }

    private void writes(HttpExchange exchange, ApiTokens.Scope scope, String path, String method) throws IOException {
        if (!scope.unrestricted()) {
            HttpJson.error(exchange, 403, "a virtual server's own token reads only");
            return;
        }
        ConfigDatabase database = server.configDatabase();
        if (database == null) {
            HttpJson.error(exchange, 409, "no configuration database (config.sql.url): NAS entries come from the file");
            return;
        }
        String by = "config.api.token";
        Matcher one = ONE.matcher(path);
        Matcher device = DEVICE.matcher(path);
        Matcher devices = DEVICES.matcher(path);
        try {
            if (device.matches() || devices.matches()) { // ADR 0077, D2
                String entry = device.matches() ? device.group(1) : devices.group(1);
                if (!entries().containsKey(entry)) {
                    HttpJson.error(exchange, 404, "no such NAS entry");
                    return;
                }
                deviceWrites(exchange, database, entry, device.matches() ? device.group(2) : null, method);
                return;
            }
            if (method.equals("POST") && (path.equals(PATH) || path.equals(PATH + "/"))) {
                Map<String, Object> body = JsonApi.body(exchange);
                if (!(body.get("name") instanceof String name)) {
                    throw new ConfigWrites.Refused(
                            422, List.of(new ConfigWrites.Problem("name", "a string, required")));
                }
                ConfigWrites.NasWritten w = database.writes()
                        .createNas(name, JsonApi.settings(body), JsonApi.secrets(body, false), generate(body), by);
                written(exchange, 201, name, w);
            } else if (method.equals("PUT") && one.matches()) {
                Long expected = JsonApi.ifMatch(exchange);
                if (expected == null) {
                    return;
                }
                Map<String, Object> body = JsonApi.body(exchange);
                ConfigWrites.NasWritten w = database.writes()
                        .replaceNas(
                                one.group(1),
                                JsonApi.settings(body),
                                JsonApi.secrets(body, true),
                                generate(body),
                                expected,
                                by);
                written(exchange, 200, one.group(1), w);
            } else if (method.equals("DELETE") && one.matches()) {
                Long expected = JsonApi.ifMatch(exchange);
                if (expected == null) {
                    return;
                }
                database.writes().deleteNas(one.group(1), expected, by);
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
            } else {
                HttpJson.error(exchange, 405, "not a request of /nas-clients");
            }
        } catch (ConfigWrites.Refused e) {
            JsonApi.refused(exchange, e);
        }
    }

    /** {@code generate}: the secrets the server makes, comma-separated ({@code "secret, tacacs.key"}). */
    private static Set<String> generate(Map<String, Object> body) throws ConfigWrites.Refused {
        Object generate = body.getOrDefault("generate", "");
        if (!(generate instanceof String list)) {
            throw new ConfigWrites.Refused(
                    422,
                    List.of(new ConfigWrites.Problem("generate", "secret names, comma-separated, e.g. \"secret\"")));
        }
        Set<String> out = new TreeSet<>();
        for (String k : list.split(",")) {
            if (!k.isBlank()) {
                out.add(k.trim());
            }
        }
        return out;
    }

    private static void written(HttpExchange exchange, int status, String name, ConfigWrites.NasWritten w)
            throws IOException {
        JsonWriter json = new JsonWriter().field("name", name).field("version", w.version());
        if (!w.generated().isEmpty()) { // shown this once: the database has them sealed, nothing logs them
            json.object("secrets");
            w.generated().forEach(json::field);
            json.end();
        }
        json.field("applied", w.refusal() == null);
        if (w.refusal() != null) {
            json.field("refused", w.refusal());
        }
        exchange.getResponseHeaders().set("ETag", "\"" + w.version() + "\"");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        HttpJson.respond(exchange, status, json.finish());
    }

    private static String query(HttpExchange exchange, String key) {
        String q = exchange.getRequestURI().getQuery();
        if (q == null) {
            return null;
        }
        for (String part : q.split("&")) {
            int eq = part.indexOf('=');
            if (eq > 0 && part.substring(0, eq).equals(key)) {
                return java.net.URLDecoder.decode(part.substring(eq + 1), java.nio.charset.StandardCharsets.UTF_8);
            }
        }
        return null;
    }
}

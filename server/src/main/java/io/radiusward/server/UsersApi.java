/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.EditableStore;
import io.radiusward.auth.EditableStore.StoredUser;
import io.radiusward.auth.ItemParser;
import io.radiusward.auth.StoreUnavailableException;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code /users} on the management port (ADR 0083), with {@code config.api.token}: the users of the writable SQL
 * stores, listed, read, added, changed and deleted. The tables keep what the server reads at a login; the API writes
 * only what it checked: a password as {@code NT-Password} or bcrypt, never in cleartext; the check items it knows
 * ({@code Auth-Type := Reject} for disabled, {@code Expiration}, {@code Login-Time}, {@code Simultaneous-Use},
 * {@code Pool-Name}); reply items the dictionary knows. Other check items a user has are kept as they are. Lists are
 * comma-separated strings, reply items one per line, as the other APIs take them.
 *
 * <pre>
 * GET    /users/stores                      the writable stores, with the virtual servers that ask them
 * GET    /users/stores/{store}/groups       the groups of a store
 * GET    /users/{store}?q=&amp;group=&amp;limit=&amp;after=  users in name order
 * GET    /users/{store}/{name}              one user, with its version
 * POST   /users/{store}                     add: {"name", "fullName", "groups", "logsInWith", "password" or
 *                                           "generatePassword", "passwordWorksWith", "disabled", "expiration",
 *                                           "loginTime", "simultaneousUse", "poolName", "replies"}
 * PUT    /users/{store}/{name}              change, If-Match: its version; no password: the one it has stays
 * DELETE /users/{store}/{name}              If-Match: its version
 * GET    /users/groups/{store}               the groups with their rules and members
 * GET    /users/groups/{store}/{name}        one group, with its version
 * POST   /users/groups/{store}               add: {"name", "vlan", "loginTime", "simultaneousUse", "sessionTimeout",
 *                                           "poolName", "onlyWhen", "replies"}
 * PUT    /users/groups/{store}/{name}        change its items, If-Match: its version; its members stay
 * DELETE /users/groups/{store}/{name}        If-Match: its version; it leaves every user's groups
 * GET    /users/directory/{store}?q=&amp;limit=  a directory's users (read-only): name, full name, principal, entry,
 *                                           groups, enabled; "more" when it has more that match
 * GET    /users/directory/{store}/{name}     the user a login named so would find
 * </pre>
 */
final class UsersApi implements HttpHandler {

    private static final Pattern STORE = Pattern.compile("/users/([A-Za-z0-9][A-Za-z0-9_:-]{0,80})");
    private static final Pattern USER = Pattern.compile("/users/([A-Za-z0-9][A-Za-z0-9_:-]{0,80})/(.+)");
    private static final Pattern GROUPS = Pattern.compile("/users/stores/([A-Za-z0-9][A-Za-z0-9_:-]{0,80})/groups");
    private static final Pattern DIRECTORY = Pattern.compile("/users/directory/([A-Za-z0-9][A-Za-z0-9_:-]{0,80})");
    private static final Pattern DIRECTORY_ONE =
            Pattern.compile("/users/directory/([A-Za-z0-9][A-Za-z0-9_:-]{0,80})/(.+)");
    private static final Pattern GROUP_STORE = Pattern.compile("/users/groups/([A-Za-z0-9][A-Za-z0-9_:-]{0,80})");
    private static final Pattern GROUP_ONE = Pattern.compile("/users/groups/([A-Za-z0-9][A-Za-z0-9_:-]{0,80})/(.+)");

    /** Comparisons: a group's conditions, "only when the request matches". */
    static final Set<String> COMPARISONS = Set.of("==", "!=", "<", ">", "<=", ">=", "=~", "!~");

    /** Check items a group's fields write. */
    static final Set<String> GROUP_CHECKS = Set.of("login-time", "simultaneous-use", "pool-name");

    /** Reply items a group's fields write: the VLAN's three, and the session time. */
    static final Set<String> GROUP_REPLIES =
            Set.of("tunnel-type", "tunnel-medium-type", "tunnel-private-group-id", "session-timeout");

    /** A user's name: what a NAS sends as User-Name, a MAC address for a device. */
    static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._@:+-]{0,252}");

    static final Pattern GROUP = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");

    /** Check items the API writes; any other a user has stays as it is. */
    static final Set<String> MANAGED = Set.of("auth-type", "expiration", "login-time", "simultaneous-use", "pool-name");

    /** How the {@code Expiration} check item is written: the end of the day given, as the server reads it. */
    private static final DateTimeFormatter EXPIRATION =
            DateTimeFormatter.ofPattern("MMM d yyyy HH:mm:ss", Locale.ENGLISH);

    private static final DateTimeFormatter EXPIRATION_READ =
            DateTimeFormatter.ofPattern("MMM d yyyy[ HH:mm[:ss]]", Locale.ENGLISH);

    private final ApiTokens tokens;
    private final RadiusServer server;
    private final HttpHandler own = JsonApi.onOwnThread("users-api", this::answer);

    UsersApi(ApiTokens tokens, RadiusServer server) {
        this.tokens = tokens;
        this.server = server;
    }

    @Override
    public void handle(HttpExchange exchange) throws IOException {
        own.handle(exchange);
    }

    private void answer(HttpExchange exchange) throws IOException {
        ApiTokens.Scope scope = tokens.scope(exchange);
        if (scope == null) {
            HttpJson.error(exchange, 401, "missing or wrong bearer token");
            return;
        }
        if (!scope.unrestricted()) {
            HttpJson.error(exchange, 403, "a virtual server's own token reads and changes no users");
            return;
        }
        String path = exchange.getRequestURI().getPath();
        String method = exchange.getRequestMethod();
        try {
            if (path.equals("/users/stores") && method.equals("GET")) {
                stores(exchange);
                return;
            }
            Matcher m = GROUPS.matcher(path);
            if (m.matches() && method.equals("GET")) {
                JsonWriter json = new JsonWriter().array("groups");
                store(m.group(1)).groups().forEach(json::value);
                HttpJson.respond(exchange, 200, json.end().finish());
                return;
            }
            m = DIRECTORY.matcher(path);
            if (m.matches() && method.equals("GET")) {
                io.radiusward.auth.SearchableStore d = directory(m.group(1));
                Map<String, String> q = HttpJson.query(exchange.getRequestURI().getRawQuery());
                int limit;
                try {
                    limit = Math.clamp(Integer.parseInt(q.getOrDefault("limit", "100")), 1, 500);
                } catch (NumberFormatException e) {
                    limit = 100;
                }
                io.radiusward.auth.SearchableStore.Result r = d.search(q.getOrDefault("q", ""), limit);
                JsonWriter json = new JsonWriter().field("more", r.more()).array("users");
                for (io.radiusward.auth.SearchableStore.Found f : r.found()) {
                    json.object();
                    found(json, f);
                    json.end();
                }
                HttpJson.respond(exchange, 200, json.end().finish());
                return;
            }
            m = DIRECTORY_ONE.matcher(path);
            if (m.matches() && method.equals("GET")) {
                Optional<io.radiusward.auth.SearchableStore.Found> f =
                        directory(m.group(1)).describe(m.group(2));
                if (f.isEmpty()) {
                    HttpJson.error(exchange, 404, "no user " + m.group(2));
                    return;
                }
                JsonWriter json = new JsonWriter();
                found(json, f.get());
                HttpJson.respond(exchange, 200, json.finish());
                return;
            }
            m = GROUP_STORE.matcher(path);
            if (m.matches()) {
                EditableStore store = store(m.group(1));
                switch (method) {
                    case "GET" -> {
                        JsonWriter json = new JsonWriter().array("groups");
                        for (EditableStore.StoredGroup g : store.groupList()) {
                            json.object();
                            groupFields(json, g);
                            json.end();
                        }
                        HttpJson.respond(exchange, 200, json.end().finish());
                    }
                    case "POST" -> {
                        Map<String, Object> body = JsonApi.body(exchange);
                        String name = text(body, "name");
                        long v = store.createGroup(groupOf(body, name, null, true));
                        answer(exchange, 201, name, v, null);
                    }
                    default -> HttpJson.error(exchange, 405, "GET or POST");
                }
                return;
            }
            m = GROUP_ONE.matcher(path);
            if (m.matches()) {
                EditableStore store = store(m.group(1));
                String name = m.group(2);
                Optional<EditableStore.StoredGroup> was = store.group(name);
                if (was.isEmpty()) {
                    HttpJson.error(exchange, 404, "no group " + name);
                    return;
                }
                switch (method) {
                    case "GET" -> {
                        JsonWriter json = new JsonWriter();
                        groupFields(json, was.get());
                        HttpJson.respond(exchange, 200, json.finish());
                    }
                    case "PUT" -> {
                        Long version = JsonApi.ifMatch(exchange);
                        if (version == null) {
                            return;
                        }
                        long v = store.replaceGroup(groupOf(JsonApi.body(exchange), name, was.get(), false), version);
                        answer(exchange, 200, name, v, null);
                    }
                    case "DELETE" -> {
                        Long version = JsonApi.ifMatch(exchange);
                        if (version == null) {
                            return;
                        }
                        store.deleteGroup(name, version);
                        exchange.sendResponseHeaders(204, -1);
                        exchange.close();
                    }
                    default -> HttpJson.error(exchange, 405, "GET, PUT or DELETE");
                }
                return;
            }
            m = STORE.matcher(path);
            if (m.matches()) {
                EditableStore store = store(m.group(1));
                switch (method) {
                    case "GET" -> list(exchange, store);
                    case "POST" -> create(exchange, store);
                    default -> HttpJson.error(exchange, 405, "GET or POST");
                }
                return;
            }
            m = USER.matcher(path);
            if (m.matches()) {
                EditableStore store = store(m.group(1));
                String name = stored(store, m.group(2));
                switch (method) {
                    case "GET" -> one(exchange, store, name);
                    case "PUT" -> replace(exchange, store, name);
                    case "DELETE" -> delete(exchange, store, name);
                    default -> HttpJson.error(exchange, 405, "GET, PUT or DELETE");
                }
                return;
            }
            HttpJson.error(exchange, 404, "no such path");
        } catch (ConfigWrites.Refused e) {
            JsonApi.refused(exchange, e);
        } catch (EditableStore.Refused e) {
            HttpJson.error(exchange, e.status(), e.getMessage());
        } catch (StoreUnavailableException e) {
            HttpJson.error(exchange, 503, "the store does not answer: " + e.getMessage());
        }
    }

    private void stores(HttpExchange exchange) throws IOException {
        JsonWriter json = new JsonWriter().array("stores");
        for (RadiusServer.UserStore s : server.userStores()) {
            json.object()
                    .field("id", s.id())
                    .field("name", s.name())
                    .field("writable", s.store() != null)
                    .field("directory", s.directory() != null);
            if (s.blockIn() != null) {
                json.field("blockIn", s.blockIn()); // a user refused there is refused before the directory is asked
            }
            json.array("virtualServers");
            s.virtualServers().forEach(json::value);
            json.end().end();
        }
        HttpJson.respond(exchange, 200, json.end().finish());
    }

    private io.radiusward.auth.SearchableStore directory(String id) throws ConfigWrites.Refused {
        return server.userStores().stream()
                .filter(s -> s.id().equals(id) && s.directory() != null)
                .findFirst()
                .orElseThrow(() -> new ConfigWrites.Refused(404, "no directory store " + id))
                .directory();
    }

    private static void found(JsonWriter json, io.radiusward.auth.SearchableStore.Found f) {
        json.field("name", f.name())
                .field("fullName", f.fullName())
                .field("principal", f.principal())
                .field("dn", f.dn())
                .field("groups", String.join(", ", f.groups()))
                .field("enabled", f.enabled());
    }

    /**
     * The name a user is kept under: a MAC address in another notation is the device kept in the store's
     * {@code mac.format} ({@code AA:BB:…} finds {@code aabb…}); a name kept as it was written wins.
     */
    static String stored(EditableStore store, String name) throws StoreUnavailableException {
        if (mac(name) == null || store.get(name).isPresent()) {
            return name;
        }
        return mac(name, store.macFormat());
    }

    private EditableStore store(String id) throws ConfigWrites.Refused {
        return server.userStores().stream()
                .filter(s -> s.id().equals(id) && s.store() != null)
                .findFirst()
                .orElseThrow(() -> new ConfigWrites.Refused(
                        404, "no writable store " + id + " (auth.store.<name>.writable = true, ADR 0083)"))
                .store();
    }

    private void list(HttpExchange exchange, EditableStore store)
            throws IOException, ConfigWrites.Refused, StoreUnavailableException {
        Map<String, String> q = HttpJson.query(exchange.getRequestURI().getRawQuery());
        int limit;
        try {
            limit = Math.clamp(Integer.parseInt(q.getOrDefault("limit", "100")), 1, 500);
        } catch (NumberFormatException e) {
            limit = 100;
        }
        String after = q.get("after");
        EditableStore.Kind kind = switch (q.getOrDefault("kind", "")) {
            case "", "all" -> EditableStore.Kind.ALL;
            case "people" -> EditableStore.Kind.PEOPLE;
            case "devices" -> EditableStore.Kind.DEVICES;
            default ->
                throw new ConfigWrites.Refused(
                        422, List.of(new ConfigWrites.Problem("kind", "all, people or devices")));
        };
        EditableStore.Page page = store.list(
                q.getOrDefault("q", ""),
                q.getOrDefault("group", ""),
                kind,
                limit,
                after == null || after.isEmpty() ? null : after);
        JsonWriter json = new JsonWriter().field("total", page.total());
        if (page.next() != null) {
            json.field("next", page.next());
        }
        json.array("users");
        for (StoredUser u : page.users()) {
            json.object();
            fields(json, u);
            json.end();
        }
        HttpJson.respond(exchange, 200, json.end().finish());
    }

    private void one(HttpExchange exchange, EditableStore store, String name)
            throws IOException, StoreUnavailableException {
        Optional<StoredUser> u = store.get(name);
        if (u.isEmpty()) {
            HttpJson.error(exchange, 404, "no user " + name);
            return;
        }
        JsonWriter json = new JsonWriter();
        fields(json, u.get());
        HttpJson.respond(exchange, 200, json.finish());
    }

    /** A user as the API shows it: never a password or its hash, only which kind it is. */
    static void fields(JsonWriter json, StoredUser u) {
        json.field("name", u.name())
                .field("device", mac(u.name()) != null)
                .field("fullName", u.fullName())
                .field("groups", String.join(", ", u.groups()))
                .field("password", passwordKind(u.checks()))
                .field(
                        "disabled",
                        u.checks().stream()
                                .anyMatch(i -> i.attribute().equalsIgnoreCase("Auth-Type")
                                        && i.value().equalsIgnoreCase("Reject")));
        String expiration = check(u, "Expiration");
        if (expiration != null) {
            LocalDate day = day(expiration);
            json.field("expiration", day == null ? expiration : day.toString());
        }
        for (String[] f : new String[][] {
            {"loginTime", "Login-Time"}, {"simultaneousUse", "Simultaneous-Use"}, {"poolName", "Pool-Name"}
        }) {
            String v = check(u, f[1]);
            if (v != null) {
                json.field(f[0], v);
            }
        }
        boolean byMac = logsInByMac(u);
        json.field("logsInWith", byMac ? "mac" : passwordKind(u.checks()).equals("none") ? "certificate" : "password");
        json.field("replies", lines(u.replies()));
        List<AttributeItem> others = u.checks().stream()
                .filter(i -> !MANAGED.contains(i.attribute().toLowerCase(Locale.ROOT)) && !isPassword(i))
                .toList();
        if (!others.isEmpty()) {
            json.field("otherChecks", lines(others)); // written by hand: kept, not changed here
        }
        if (u.passwordSetAt() != null) {
            json.field("passwordSetAt", u.passwordSetAt().toString());
        }
        if (u.created() != null) {
            json.field("created", u.created().toString());
        }
        if (u.changed() != null) {
            json.field("changed", u.changed().toString());
        }
        json.field("version", u.version());
    }

    /** {@code nt}, {@code bcrypt}, {@code cleartext}, {@code other} (another hash written by hand) or {@code none}. */
    static String passwordKind(List<AttributeItem> checks) {
        String kind = "none";
        for (AttributeItem i : checks) {
            String a = i.attribute().toLowerCase(Locale.ROOT);
            if (a.equals("nt-password")) {
                return "nt";
            } else if (a.equals("crypt-password") && i.value().startsWith("$2")) {
                kind = "bcrypt";
            } else if (a.equals("cleartext-password") && kind.equals("none")) {
                kind = "cleartext";
            } else if (isPassword(i) && kind.equals("none")) {
                kind = "other";
            }
        }
        return kind;
    }

    private static boolean isPassword(AttributeItem i) {
        String a = i.attribute().toLowerCase(Locale.ROOT);
        return a.endsWith("-password");
    }

    private static String check(StoredUser u, String attribute) {
        return u.checks().stream()
                .filter(i -> i.attribute().equalsIgnoreCase(attribute))
                .map(AttributeItem::value)
                .findFirst()
                .orElse(null);
    }

    private static LocalDate day(String expiration) {
        try {
            return LocalDate.parse(expiration.trim(), EXPIRATION_READ);
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    /** Items one per line, in the users-file syntax: {@code Cisco-AVPair += "ip:inacl#101=permit ip any any"}. */
    static String lines(List<AttributeItem> items) {
        List<String> out = new ArrayList<>();
        for (AttributeItem i : items) {
            String v = i.value();
            boolean quote = !v.matches("[A-Za-z0-9._:/-]+");
            out.add(i.attribute() + " " + i.op() + " "
                    + (quote ? "\"" + v.replace("\\", "\\\\").replace("\"", "\\\"") + "\"" : v));
        }
        return String.join("\n", out);
    }

    private void create(HttpExchange exchange, EditableStore store)
            throws IOException, ConfigWrites.Refused, StoreUnavailableException {
        Map<String, Object> body = JsonApi.body(exchange);
        String name = text(body, "name");
        if (text(body, "logsInWith").equals("mac")) {
            name = mac(name, store.macFormat()); // as the NAS clients send it as User-Name
        } else if (mac(name) != null && !mac(name, store.macFormat()).equals(name)) {
            String device = mac(name, store.macFormat());
            if (store.get(device).isPresent()) {
                throw new EditableStore.Refused(
                        409, name + " is the MAC address of " + device + ", which exists already");
            }
        }
        Written w = written(body, name, null, true);
        long version = store.create(w.user());
        answer(exchange, 201, w.user().name(), version, w.generated());
    }

    private void replace(HttpExchange exchange, EditableStore store, String name)
            throws IOException, ConfigWrites.Refused, StoreUnavailableException {
        Long version = JsonApi.ifMatch(exchange);
        if (version == null) {
            return;
        }
        Map<String, Object> body = JsonApi.body(exchange);
        Optional<StoredUser> before = store.get(name);
        if (before.isEmpty()) {
            HttpJson.error(exchange, 404, "no user " + name);
            return;
        }
        Written w = written(body, name, before.get(), false);
        long now = store.replace(w.user(), version, w.keepPassword());
        answer(exchange, 200, name, now, w.generated());
    }

    private void delete(HttpExchange exchange, EditableStore store, String name)
            throws IOException, StoreUnavailableException {
        Long version = JsonApi.ifMatch(exchange);
        if (version == null) {
            return;
        }
        store.delete(name, version);
        exchange.sendResponseHeaders(204, -1);
        exchange.close();
    }

    private static void answer(HttpExchange exchange, int status, String name, long version, String generated)
            throws IOException {
        JsonWriter json = new JsonWriter().field("name", name).field("version", version);
        if (generated != null) {
            json.field("password", generated); // answered once: kept nowhere but as its hash
        }
        HttpJson.respond(exchange, status, json.finish());
    }

    /** What a write stores: the user, whether its password rows stay, the password generated for it. */
    /**
     * Whether {@code u} logs in by its MAC address alone: {@code Auth-Type := Accept}, or, disabled, a MAC-named user
     * with {@code Auth-Type := Reject} and no password (a device disabled stays a device).
     */
    static boolean logsInByMac(StoredUser u) {
        String authType = check(u, "Auth-Type");
        if ("Accept".equalsIgnoreCase(authType)) {
            return true;
        }
        return "Reject".equalsIgnoreCase(authType)
                && mac(u.name()) != null
                && passwordKind(u.checks()).equals("none");
    }

    record Written(StoredUser user, boolean keepPassword, String generated) {}

    /**
     * The user {@code body} describes, checked field by field (422 with every problem at once); {@code before}: as it
     * is, for a change (its other check items kept); {@code creating}: a password is required unless it logs in with a
     * certificate.
     */
    Written written(Map<String, Object> body, String name, StoredUser before, boolean creating)
            throws ConfigWrites.Refused {
        List<ConfigWrites.Problem> problems = new ArrayList<>();
        if (creating && (name.isEmpty() || !NAME.matcher(name).matches())) {
            problems.add(new ConfigWrites.Problem("name", "letters, digits and . _ @ : + -, at most 253"));
        }
        String fullName = text(body, "fullName");
        if (fullName.length() > 200 || fullName.chars().anyMatch(Character::isISOControl)) {
            problems.add(new ConfigWrites.Problem("fullName", "at most 200 characters, on one line"));
        }
        List<String> groups = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (String g : text(body, "groups").split(",")) {
            String group = g.strip();
            if (group.isEmpty()) {
                continue;
            }
            if (!GROUP.matcher(group).matches()) {
                problems.add(new ConfigWrites.Problem("groups", group + ": letters, digits and . _ -, at most 64"));
            } else if (!seen.add(group)) {
                problems.add(new ConfigWrites.Problem("groups", group + " twice"));
            } else {
                groups.add(group);
            }
        }
        if (groups.size() > 20) {
            problems.add(new ConfigWrites.Problem("groups", "at most 20 groups"));
        }
        // the password
        String logsIn = text(body, "logsInWith").isEmpty() ? "password" : text(body, "logsInWith");
        String password = text(body, "password");
        boolean generate = "true".equals(text(body, "generatePassword"));
        String worksWith = text(body, "passwordWorksWith").isEmpty() ? "peap" : text(body, "passwordWorksWith");
        if (!Set.of("password", "certificate", "mac").contains(logsIn)) {
            problems.add(new ConfigWrites.Problem("logsInWith", "password, certificate or mac"));
        }
        if (logsIn.equals("mac") && mac(name) == null) {
            problems.add(new ConfigWrites.Problem(
                    "name",
                    "a MAC address, in any notation: aa:bb:cc:dd:ee:ff,"
                            + " AA-BB-CC-DD-EE-FF, aabb.ccdd.eeff or aabbccddeeff"));
        }
        if (!worksWith.equals("peap") && !worksWith.equals("pap")) {
            problems.add(new ConfigWrites.Problem("passwordWorksWith", "peap (NT hash) or pap (bcrypt)"));
        }
        if (!password.isEmpty() && (password.length() > 128 || password.chars().anyMatch(Character::isISOControl))) {
            problems.add(new ConfigWrites.Problem("password", "at most 128 characters, without control characters"));
        } else if (worksWith.equals("pap") && password.getBytes(StandardCharsets.UTF_8).length > 72) {
            // bcrypt reads 72 bytes of a password: a longer one would match every password it begins with
            problems.add(new ConfigWrites.Problem("password", "at most 72 bytes for pap (bcrypt reads no more)"));
        }
        boolean newPassword = logsIn.equals("password") && (generate || !password.isEmpty());
        // a password login needs a password: a new one, or the one it has (a certificate user or a device has none)
        boolean hasOne = before != null && !passwordKind(before.checks()).equals("none");
        if (logsIn.equals("password") && !newPassword && (creating || !hasOne)) {
            problems.add(new ConfigWrites.Problem("password", "a password, or generatePassword: true"));
        }
        // check items
        List<AttributeItem> checks = new ArrayList<>();
        if ("true".equals(text(body, "disabled"))) {
            checks.add(new AttributeItem("Auth-Type", ":=", "Reject"));
        } else if (logsIn.equals("mac")) { // MAC authentication: let in by its name alone
            checks.add(new AttributeItem("Auth-Type", ":=", "Accept"));
        }
        String expiration = text(body, "expiration");
        if (!expiration.isEmpty()) {
            try {
                LocalDate day = LocalDate.parse(expiration);
                checks.add(new AttributeItem(
                        "Expiration", ":=", day.atTime(23, 59, 59).format(EXPIRATION)));
            } catch (DateTimeParseException e) {
                problems.add(new ConfigWrites.Problem(
                        "expiration", "a day as 2027-03-31: the user may log in until its" + " end"));
            }
        }
        String loginTime = text(body, "loginTime");
        if (!loginTime.isEmpty()) {
            if (LoginTime.parse(loginTime) == null) {
                problems.add(new ConfigWrites.Problem("loginTime", "days and hours such as Wk0800-1800,Sa0900-1300"));
            } else {
                checks.add(new AttributeItem("Login-Time", ":=", loginTime));
            }
        }
        String simultaneous = text(body, "simultaneousUse");
        if (!simultaneous.isEmpty()) {
            if (!simultaneous.matches("[1-9]\\d{0,2}")) {
                problems.add(new ConfigWrites.Problem("simultaneousUse", "1 to 999 devices at once"));
            } else {
                checks.add(new AttributeItem("Simultaneous-Use", ":=", simultaneous));
            }
        }
        String pool = text(body, "poolName");
        if (!pool.isEmpty()) {
            if (!pool.matches("[a-z0-9][a-z0-9_-]{0,62}")) {
                problems.add(new ConfigWrites.Problem("poolName", "a pool's name, such as vpn"));
            } else {
                checks.add(new AttributeItem("Pool-Name", ":=", pool));
            }
        }
        // reply items: the dictionary's attributes, with =, := or +=
        List<AttributeItem> replies = new ArrayList<>();
        String text = text(body, "replies").strip();
        if (!text.isEmpty()) {
            try {
                for (AttributeItem i : ItemParser.parse(
                        String.join(
                                ", ",
                                text.lines()
                                        .map(String::strip)
                                        .filter(l -> !l.isEmpty())
                                        .toList()),
                        "replies")) {
                    if (!Set.of("=", ":=", "+=").contains(i.op())) {
                        problems.add(new ConfigWrites.Problem(
                                "replies", i.attribute() + " " + i.op() + ": a reply item takes =, := or +="));
                    } else if (server.dictionary().find(i.attribute()) == null) {
                        problems.add(new ConfigWrites.Problem(
                                "replies", i.attribute() + ": not an attribute of the dictionary"));
                    } else if (MANAGED.contains(i.attribute().toLowerCase(Locale.ROOT)) || isPassword(i)) {
                        problems.add(new ConfigWrites.Problem("replies", i.attribute() + " is a check item"));
                    } else {
                        replies.add(i);
                    }
                }
            } catch (IllegalArgumentException e) {
                problems.add(new ConfigWrites.Problem("replies", e.getMessage()));
            }
        }
        if (replies.size() > 50) {
            problems.add(new ConfigWrites.Problem("replies", "at most 50 reply items"));
        }
        if (!problems.isEmpty()) {
            throw new ConfigWrites.Refused(422, problems);
        }
        String generated = null;
        List<AttributeItem> all = new ArrayList<>();
        if (newPassword) {
            String clear = generate ? PasswordHashes.generate() : password;
            generated = generate ? clear : null;
            all.add(
                    worksWith.equals("peap")
                            ? new AttributeItem("NT-Password", ":=", PasswordHashes.nt(clear))
                            : new AttributeItem("Crypt-Password", ":=", PasswordHashes.bcrypt(clear)));
        }
        if (before != null) { // what the API does not write stays: check items written by hand
            before.checks().stream()
                    .filter(i -> !MANAGED.contains(i.attribute().toLowerCase(Locale.ROOT)) && !isPassword(i))
                    .forEach(all::add);
        }
        all.addAll(checks);
        // a certificate login keeps no password; otherwise the one it has stays unless a new one is given
        boolean keepPassword = before != null && !newPassword && logsIn.equals("password");
        Instant now = Instant.now();
        return new Written(
                new StoredUser(
                        before == null ? name : before.name(), fullName, groups, all, replies, null, now, now, 0),
                keepPassword,
                generated);
    }

    /** A group as the API shows it: its fields, the items it does not write apart, its members and version. */
    static void groupFields(JsonWriter json, EditableStore.StoredGroup g) {
        json.field("name", g.name());
        String vlan = item(g.replies(), "Tunnel-Private-Group-Id");
        if (vlan != null) {
            json.field("vlan", vlan);
        }
        for (String[] f : new String[][] {
            {"loginTime", "Login-Time"}, {"simultaneousUse", "Simultaneous-Use"}, {"poolName", "Pool-Name"}
        }) {
            String v = item(g.checks(), f[1]);
            if (v != null) {
                json.field(f[0], v);
            }
        }
        String timeout = item(g.replies(), "Session-Timeout");
        if (timeout != null) {
            json.field("sessionTimeout", timeout);
        }
        json.field(
                "onlyWhen",
                lines(g.checks().stream()
                        .filter(i -> COMPARISONS.contains(i.op()))
                        .toList()));
        json.field(
                "replies",
                lines(g.replies().stream()
                        .filter(i -> !GROUP_REPLIES.contains(i.attribute().toLowerCase(Locale.ROOT)))
                        .toList()));
        List<AttributeItem> others = g.checks().stream()
                .filter(i -> !COMPARISONS.contains(i.op())
                        && !GROUP_CHECKS.contains(i.attribute().toLowerCase(Locale.ROOT)))
                .toList();
        if (!others.isEmpty()) {
            json.field("otherChecks", lines(others));
        }
        json.field("members", g.members());
        if (g.changed() != null) {
            json.field("changed", g.changed().toString());
        }
        json.field("version", g.version());
    }

    private static String item(List<AttributeItem> items, String attribute) {
        return items.stream()
                .filter(i -> i.attribute().equalsIgnoreCase(attribute))
                .map(AttributeItem::value)
                .findFirst()
                .orElse(null);
    }

    /** The group {@code body} describes, checked field by field (422 with every problem at once). */
    EditableStore.StoredGroup groupOf(
            Map<String, Object> body, String name, EditableStore.StoredGroup before, boolean creating)
            throws ConfigWrites.Refused {
        List<ConfigWrites.Problem> problems = new ArrayList<>();
        if (creating && !GROUP.matcher(name).matches()) {
            problems.add(new ConfigWrites.Problem("name", "letters, digits and . _ -, at most 64"));
        }
        List<AttributeItem> checks = new ArrayList<>();
        List<AttributeItem> replies = new ArrayList<>();
        String vlan = text(body, "vlan");
        if (!vlan.isEmpty()) {
            if (!vlan.matches("[1-9]\\d{0,3}") || Integer.parseInt(vlan) > 4094) {
                problems.add(new ConfigWrites.Problem("vlan", "a VLAN from 1 to 4094"));
            } else { // the three together, as switches and controllers need them
                replies.add(new AttributeItem("Tunnel-Type", ":=", "VLAN"));
                replies.add(new AttributeItem("Tunnel-Medium-Type", ":=", "IEEE-802"));
                replies.add(new AttributeItem("Tunnel-Private-Group-Id", ":=", vlan));
            }
        }
        String loginTime = text(body, "loginTime");
        if (!loginTime.isEmpty()) {
            if (LoginTime.parse(loginTime) == null) {
                problems.add(new ConfigWrites.Problem("loginTime", "days and hours such as Wk0800-1800,Sa0900-1300"));
            } else {
                checks.add(new AttributeItem("Login-Time", ":=", loginTime));
            }
        }
        String simultaneous = text(body, "simultaneousUse");
        if (!simultaneous.isEmpty()) {
            if (!simultaneous.matches("[1-9]\\d{0,2}")) {
                problems.add(new ConfigWrites.Problem("simultaneousUse", "1 to 999 devices at once"));
            } else {
                checks.add(new AttributeItem("Simultaneous-Use", ":=", simultaneous));
            }
        }
        String pool = text(body, "poolName");
        if (!pool.isEmpty()) {
            if (!pool.matches("[a-z0-9][a-z0-9_-]{0,62}")) {
                problems.add(new ConfigWrites.Problem("poolName", "a pool's name, such as vpn"));
            } else {
                checks.add(new AttributeItem("Pool-Name", ":=", pool));
            }
        }
        String timeout = text(body, "sessionTimeout");
        if (!timeout.isEmpty()) {
            if (!timeout.matches("[1-9]\\d{0,6}")) {
                problems.add(new ConfigWrites.Problem("sessionTimeout", "seconds, such as 28800 for 8 hours"));
            } else {
                replies.add(new AttributeItem("Session-Timeout", ":=", timeout));
            }
        }
        for (AttributeItem i : items(body, "onlyWhen", problems)) {
            if (!COMPARISONS.contains(i.op())) {
                problems.add(new ConfigWrites.Problem(
                        "onlyWhen",
                        i.attribute() + " " + i.op() + ": a condition compares, with == != < > <= >= =~ or !~"));
            } else if (server.dictionary().find(i.attribute()) == null) {
                problems.add(
                        new ConfigWrites.Problem("onlyWhen", i.attribute() + ": not an attribute of the dictionary"));
            } else {
                checks.add(i);
            }
        }
        for (AttributeItem i : items(body, "replies", problems)) {
            String a = i.attribute().toLowerCase(Locale.ROOT);
            if (!Set.of("=", ":=", "+=").contains(i.op())) {
                problems.add(new ConfigWrites.Problem(
                        "replies", i.attribute() + " " + i.op() + ": a reply item takes =, := or +="));
            } else if (server.dictionary().find(i.attribute()) == null) {
                problems.add(
                        new ConfigWrites.Problem("replies", i.attribute() + ": not an attribute of the dictionary"));
            } else if (GROUP_REPLIES.contains(a)) {
                problems.add(new ConfigWrites.Problem(
                        "replies", i.attribute() + ": set by the VLAN and session time fields"));
            } else if (GROUP_CHECKS.contains(a) || isPassword(i)) {
                problems.add(new ConfigWrites.Problem("replies", i.attribute() + " is a check item"));
            } else {
                replies.add(i);
            }
        }
        if (!problems.isEmpty()) {
            throw new ConfigWrites.Refused(422, problems);
        }
        if (before != null) { // its check items the API does not write stay
            before.checks().stream()
                    .filter(i -> !COMPARISONS.contains(i.op())
                            && !GROUP_CHECKS.contains(i.attribute().toLowerCase(Locale.ROOT)))
                    .forEach(checks::add);
        }
        return new EditableStore.StoredGroup(before == null ? name : before.name(), checks, replies, 0, null, 0);
    }

    /** Items written one a line, as the users file writes them; a problem for {@code field} when they do not parse. */
    private static List<AttributeItem> items(
            Map<String, Object> body, String field, List<ConfigWrites.Problem> problems) {
        String text = text(body, field).strip();
        if (text.isEmpty()) {
            return List.of();
        }
        try {
            return ItemParser.parse(
                    String.join(
                            ", ",
                            text.lines()
                                    .map(String::strip)
                                    .filter(l -> !l.isEmpty())
                                    .toList()),
                    field);
        } catch (IllegalArgumentException e) {
            problems.add(new ConfigWrites.Problem(field, e.getMessage()));
            return List.of();
        }
    }

    /** The 12 hex digits of a MAC address in any notation, lower case; {@code null} if it is none. */
    static String mac(String text) {
        String t = text == null ? "" : text.strip();
        if (!t.matches(
                "[0-9A-Fa-f]{12}|([0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{4}\\.[0-9A-Fa-f]{4}\\.[0-9A-Fa-f]{4}")) {
            return null;
        }
        return t.replaceAll("[^0-9A-Fa-f]", "").toLowerCase(Locale.ROOT);
    }

    /**
     * {@code text} (a MAC address) written as {@code format}: {@code aa:bb:cc:dd:ee:ff}, {@code AABBCCDDEEFF}, …; a
     * name that is no MAC address as it is.
     */
    static String mac(String text, String format) {
        String hex = mac(text);
        if (hex == null) {
            return text;
        }
        String out;
        if (format.contains(".")) {
            out = hex.substring(0, 4) + "." + hex.substring(4, 8) + "." + hex.substring(8);
        } else {
            char sep = format.contains(":") ? ':' : format.contains("-") ? '-' : 0;
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < 12; i += 2) {
                if (i > 0 && sep != 0) {
                    b.append(sep);
                }
                b.append(hex, i, i + 2);
            }
            out = b.toString();
        }
        return Character.isUpperCase(format.charAt(0)) ? out.toUpperCase(Locale.ROOT) : out;
    }

    private static String text(Map<String, Object> body, String key) {
        Object v = body.get(key);
        return v instanceof String s ? s.strip() : "";
    }
}

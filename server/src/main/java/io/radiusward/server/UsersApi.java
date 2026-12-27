/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import io.radiusward.auth.EditableStore;
import io.radiusward.auth.EditableStore.StoredUser;
import io.radiusward.auth.MacAddress;
import io.radiusward.auth.SearchableStore;
import io.radiusward.auth.StoreUnavailableException;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Optional;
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
 * GET    /users/{store}?q=&amp;group=&amp;limit=&amp;after=  users in name order (total=false: not counted)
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
                SearchableStore d = directory(m.group(1));
                Map<String, String> q = HttpJson.query(exchange.getRequestURI().getRawQuery());
                SearchableStore.Result r = d.search(q.getOrDefault("q", ""), limit(q));
                JsonWriter json = new JsonWriter().field("more", r.more()).array("users");
                for (SearchableStore.Found f : r.found()) {
                    json.object();
                    UserJson.found(json, f);
                    json.end();
                }
                HttpJson.respond(exchange, 200, json.end().finish());
                return;
            }
            m = DIRECTORY_ONE.matcher(path);
            if (m.matches() && method.equals("GET")) {
                Optional<SearchableStore.Found> f = directory(m.group(1)).describe(m.group(2));
                if (f.isEmpty()) {
                    HttpJson.error(exchange, 404, "no user " + m.group(2));
                    return;
                }
                JsonWriter json = new JsonWriter();
                UserJson.found(json, f.get());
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
                            UserJson.group(json, g);
                            json.end();
                        }
                        HttpJson.respond(exchange, 200, json.end().finish());
                    }
                    case "POST" -> {
                        Map<String, Object> body = JsonApi.body(exchange);
                        String name = UserItems.text(body, "name");
                        long v = store.createGroup(GroupForm.of(body, name, null, true, server.dictionary()));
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
                        UserJson.group(json, was.get());
                        HttpJson.respond(exchange, 200, json.finish());
                    }
                    case "PUT" -> {
                        Long version = JsonApi.ifMatch(exchange);
                        if (version == null) {
                            return;
                        }
                        long v = store.replaceGroup(
                                GroupForm.of(JsonApi.body(exchange), name, was.get(), false, server.dictionary()),
                                version);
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

    private SearchableStore directory(String id) throws ConfigWrites.Refused {
        return server.userStores().stream()
                .filter(s -> s.id().equals(id) && s.directory() != null)
                .findFirst()
                .orElseThrow(() -> new ConfigWrites.Refused(404, "no directory store " + id))
                .directory();
    }

    /**
     * The name a user is kept under: a MAC address in another notation is the device kept in the store's
     * {@code mac.format} ({@code AA:BB:…} finds {@code aabb…}); a name kept as it was written wins.
     */
    static String stored(EditableStore store, String name) throws StoreUnavailableException {
        if (!MacAddress.is(name) || store.get(name).isPresent()) {
            return name;
        }
        return MacAddress.format(name, store.macFormat());
    }

    /** {@code limit}: 1 to 500, 100 when it is missing or no number. */
    private static int limit(Map<String, String> q) {
        try {
            return Math.clamp(Integer.parseInt(q.getOrDefault("limit", "100")), 1, 500);
        } catch (NumberFormatException e) {
            return 100;
        }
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
        int limit = limit(q);
        String after = q.get("after");
        EditableStore.Kind kind = switch (q.getOrDefault("kind", "")) {
            case "", "all" -> EditableStore.Kind.ALL;
            case "people" -> EditableStore.Kind.PEOPLE;
            case "devices" -> EditableStore.Kind.DEVICES;
            default ->
                throw new ConfigWrites.Refused(
                        422, List.of(new ConfigWrites.Problem("kind", "all, people or devices")));
        };
        String find = q.getOrDefault("q", "");
        String group = q.getOrDefault("group", "");
        String from = after == null || after.isEmpty() ? null : after;
        EditableStore.Page page = "false".equals(q.get("total"))
                ? store.listUncounted(find, group, kind, limit, from)
                : store.list(find, group, kind, limit, from);
        JsonWriter json = new JsonWriter();
        if (page.total() >= 0) {
            json.field("total", page.total());
        }
        if (page.next() != null) {
            json.field("next", page.next());
        }
        json.array("users");
        for (StoredUser u : page.users()) {
            json.object();
            UserJson.user(json, u);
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
        UserJson.user(json, u.get());
        HttpJson.respond(exchange, 200, json.finish());
    }

    private void create(HttpExchange exchange, EditableStore store)
            throws IOException, ConfigWrites.Refused, StoreUnavailableException {
        Map<String, Object> body = JsonApi.body(exchange);
        String name = UserItems.text(body, "name");
        if (UserItems.text(body, "logsInWith").equals("mac")) {
            name = MacAddress.format(name, store.macFormat()); // as the NAS clients send it as User-Name
        } else if (MacAddress.is(name)
                && !MacAddress.format(name, store.macFormat()).equals(name)) {
            String device = MacAddress.format(name, store.macFormat());
            if (store.get(device).isPresent()) {
                throw new EditableStore.Refused(
                        409, name + " is the MAC address of " + device + ", which exists already");
            }
        }
        UserForm.Written w = UserForm.of(body, name, null, true, server.dictionary());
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
        UserForm.Written w = UserForm.of(body, name, before.get(), false, server.dictionary());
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
}

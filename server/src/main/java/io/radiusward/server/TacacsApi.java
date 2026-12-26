/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import com.sun.net.httpserver.HttpExchange;
import io.radiusward.auth.StoreUnavailableException;
import io.radiusward.common.management.JsonWriter;
import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * The TACACS+ rules on the management port, with {@code config.api.token} (ADR 0080): read-only, the rules file stays
 * their source.
 *
 * <pre>
 * GET  /tacacs/rules   the rules this server runs, as written: device groups (with the TACACS+ NAS entries each
 *                      takes in), command sets, rules in order; and the TACACS+ NAS entries nobody may log in to
 * GET  /tacacs/rules/file  the rules file's text as in use (a change that was refused is not in it), text/plain
 * POST /tacacs/check   {"user":"dave","device":"access-sw-3","command":"configure terminal"} → which rule decides,
 *                      as the server would; the user's groups looked up in the stores, or given as "groups":
 *                      "Helpdesk, NetOps"
 * </pre>
 *
 * A virtual server's token is refused: the rules file is every virtual server's.
 */
final class TacacsApi extends EveryVirtualServerApi {

    private final RadiusServer server;

    TacacsApi(ApiTokens tokens, RadiusServer server) {
        super("tacacs-api", tokens, "the TACACS+ rules are every virtual server's"); // a check may wait on a directory
        this.server = server;
    }

    @Override
    void answer(HttpExchange exchange) throws IOException {
        TacacsAuthorizations authorizations = server.tacacsAuthorizations();
        if (authorizations == null || authorizations.rules() == null) {
            HttpJson.error(exchange, 404, "no TACACS+ rules file here (tacacs.rules)");
            return;
        }
        String path = exchange.getRequestURI().getPath();
        String method = exchange.getRequestMethod();
        try {
            if (path.equals("/tacacs/rules") && method.equals("GET")) {
                rules(exchange, authorizations.rules());
            } else if (path.equals("/tacacs/rules/file") && method.equals("GET")) {
                file(exchange, authorizations.rules());
            } else if (path.equals("/tacacs/check") && method.equals("POST")) {
                check(exchange, authorizations);
            } else if (path.equals("/tacacs/rules")
                    || path.equals("/tacacs/rules/file")
                    || path.equals("/tacacs/check")) {
                HttpJson.error(exchange, 405, "GET /tacacs/rules, GET /tacacs/rules/file, POST /tacacs/check");
            } else {
                HttpJson.error(exchange, 404, "GET /tacacs/rules, POST /tacacs/check");
            }
        } catch (ConfigWrites.Refused e) {
            JsonApi.refused(exchange, e);
        }
    }

    private void rules(HttpExchange exchange, TacacsRulesFile file) throws IOException {
        TacacsRules rules = file.current();
        TacacsRulesFile.Status status = file.status();
        Map<String, TacacsConfig.Device> devices = TacacsConfig.devices(server.running());
        JsonWriter json = new JsonWriter()
                .field("path", status.path())
                .field("sha256", status.sha256())
                .field("loadedAt", Instant.ofEpochMilli(status.loadedAtMillis()).toString());
        if (status.refused() != null) {
            json.field("refused", status.refused())
                    .field(
                            "refusedAt",
                            Instant.ofEpochMilli(status.refusedAtMillis()).toString());
        }
        json.array("deviceGroups");
        for (TacacsRules.DeviceGroup g : rules.deviceGroups()) {
            json.object().field("name", g.name()).field("line", g.line()).array("members");
            g.members().forEach(json::value);
            json.end().array("devices"); // the TACACS+ NAS entries it takes in
            devices.keySet().stream().filter(d -> matches(g.members(), d)).forEach(json::value);
            json.end().end();
        }
        json.end().array("commandSets");
        for (TacacsRules.CommandSetView c : rules.commandSets()) {
            json.object().field("name", c.name()).field("line", c.line()).array("entries");
            for (TacacsRules.EntryView e : c.entries()) {
                json.object()
                        .field("line", e.line())
                        .field("result", e.permit() ? "permit" : "deny")
                        .field("pattern", e.pattern());
                if (e.note() != null) {
                    json.field("note", e.note()); // the file's comment on the line, for people reading the rules
                }
                json.end();
            }
            json.end().end();
        }
        json.end().array("rules");
        for (TacacsRules.RuleView r : rules.rules()) {
            json.object()
                    .field("line", r.line())
                    .field("users", r.users())
                    .field("devices", r.devices())
                    .field("result", r.deny() ? "deny" : "permit");
            if (!r.deny()) {
                json.field("commands", r.commands());
            }
            for (String a : r.arguments()) {
                int eq = a.indexOf('=');
                json.field(a.substring(0, eq), Long.parseLong(a.substring(eq + 1)));
            }
            json.end();
        }
        json.end().array("devices"); // every TACACS+ NAS entry, and whether anybody may log in to it
        devices.forEach((name, d) -> json.object()
                .field("name", name)
                .field("transport", d.tls() ? "tls" : "plain")
                .field("virtualServer", virtualServerOf(name))
                .field("anyonePermitted", rules.anyonePermittedOn(name))
                .end());
        json.end();
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        HttpJson.respond(exchange, 200, json.finish());
    }

    private static void file(HttpExchange exchange, TacacsRulesFile file) throws IOException {
        file.current();
        byte[] text = file.text().getBytes(java.nio.charset.StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
        exchange.getResponseHeaders().set("Content-Disposition", "attachment; filename=\"tacacs.rules\"");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Rules-Sha256", file.status().sha256());
        exchange.sendResponseHeaders(200, text.length);
        try (java.io.OutputStream out = exchange.getResponseBody()) {
            out.write(text);
        }
    }

    /** The virtual server of NAS entry {@code name}; {@code default} when it is not one here. */
    private String virtualServerOf(String name) {
        NasRegistry registry = server.registry();
        return registry.clients().stream()
                .filter(c -> c.name().equals(name))
                .findFirst()
                .map(c -> server.virtualServers().byIndex(registry.virtualServerOf(c)))
                .map(VirtualServers.VirtualServer::name)
                .orElse(VirtualServers.DEFAULT);
    }

    /** Whether NAS entry {@code device} is one of {@code members}: names, {@code *} as a wildcard. */
    static boolean matches(List<String> members, String device) {
        for (String m : members) {
            String regex = java.util.Arrays.stream(m.split("\\*", -1))
                    .map(java.util.regex.Pattern::quote)
                    .reduce((a, b) -> a + ".*" + b)
                    .orElse("");
            if (device.matches(regex)) {
                return true;
            }
        }
        return false;
    }

    private void check(HttpExchange exchange, TacacsAuthorizations authorizations)
            throws IOException, ConfigWrites.Refused {
        Map<String, Object> body = JsonApi.body(exchange);
        String user = text(body, "user");
        String device = text(body, "device");
        String command = body.get("command") == null
                ? ""
                : String.valueOf(body.get("command")).trim();
        List<ConfigWrites.Problem> problems = new ArrayList<>();
        if (user.isEmpty()) {
            problems.add(new ConfigWrites.Problem("user", "the user's name"));
        }
        if (device.isEmpty()) {
            problems.add(new ConfigWrites.Problem("device", "a NAS entry's name"));
        } else if (server.registry().clients().stream().noneMatch(c -> c.name().equals(device))) {
            problems.add(new ConfigWrites.Problem("device", "no NAS entry " + device));
        }
        if (!problems.isEmpty()) {
            throw new ConfigWrites.Refused(422, problems);
        }
        List<String> groups;
        Optional<String> knownIn = Optional.empty();
        boolean given = body.containsKey("groups");
        if (given) { // comma-separated, as the admin tool's --groups
            groups = java.util.Arrays.stream(text(body, "groups").split(","))
                    .map(String::trim)
                    .filter(g -> !g.isEmpty())
                    .toList();
        } else {
            try {
                TacacsAuthorizer.Groups.Found found = authorizations.groups().find(device, user); // one lookup
                groups = found.groups();
                knownIn = Optional.ofNullable(found.store());
            } catch (StoreUnavailableException e) {
                throw new ConfigWrites.Refused(503, "the identity stores do not answer: " + e.getMessage());
            }
        }
        String[] words = command.isEmpty() ? new String[0] : command.split("\\s+");
        String cmd = words.length == 0 ? "" : words[0];
        List<String> args = words.length <= 1 ? List.of() : List.of(words).subList(1, words.length);
        TacacsRules.Decision d = authorizations.rules().current().decide(user, groups, device, "shell", cmd, args);
        JsonWriter json = new JsonWriter()
                .field("permitted", d.permitted())
                .field("line", d.line())
                .field("reason", d.reason())
                .field("groupsFrom", given ? "given" : "stores");
        if (knownIn.isPresent()) { // the store that knows the user; none said: no store does (or none was asked)
            json.field("knownIn", knownIn.get());
        }
        json.array("groups");
        groups.forEach(json::value);
        json.end();
        if (d.commandSet() != null) {
            json.field("commandSet", d.commandSet());
        }
        if (d.pattern() != null) {
            json.field("pattern", d.pattern());
        }
        for (String a : d.arguments()) {
            int eq = a.indexOf('=');
            json.field(a.substring(0, eq), Long.parseLong(a.substring(eq + 1)));
        }
        HttpJson.respond(exchange, 200, json.finish());
    }

    private static String text(Map<String, Object> body, String key) {
        Object v = body.get(key);
        return v == null ? "" : String.valueOf(v).trim();
    }
}

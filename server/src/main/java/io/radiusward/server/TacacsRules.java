/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.config.ConfigException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Predicate;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * The TACACS+ authorization rules ({@code tacacs.rules}, ADR 0070 D2): who may start a shell on which devices with
 * which privilege, and which commands they may run there. A file in the style of the users file:
 *
 * <pre>
 * # device groups: NAS entry names, * as a wildcard
 * devices core     core-sw-1 core-sw-2
 * devices access   access-*
 *
 * # command sets: patterns over the whole command line, the first that matches decides
 * commands show-only
 *     permit  show .*
 *     permit  ping .*
 *     deny    .*
 *
 * # rules: users (a name, group:&lt;store group&gt; or *, comma-separated) and what they get; the first rule whose
 * # users and devices match decides, and none matching denies
 * group:NetOps      devices=core,access  priv-lvl=15  commands=all
 * group:Helpdesk    devices=access       priv-lvl=1   commands=show-only  timeout=60
 * contractor-1      deny
 * alice,bob         devices=lab          priv-lvl=15  commands=all  idletime=15
 * </pre>
 *
 * A shell's start ({@code service=shell} with an empty {@code cmd}) is permitted with the rule's {@code priv-lvl},
 * {@code timeout} and {@code idletime} (minutes, RFC 8907 §8.2); a command ({@code cmd} with its {@code cmd-arg}s, a
 * trailing {@code <cr>} left out) is permitted if the rule's command set permits its line: {@code all} permits every
 * command, {@code none} (the default) none. Other services are denied. User names match exactly, group names
 * ignoring case. Immutable; thread-safe.
 */
public final class TacacsRules {

    /** No rule: every request denied. */
    public static final TacacsRules NONE = new TacacsRules(List.of());

    /**
     * What decides a request.
     *
     * @param permitted PASS_ADD, or FAIL
     * @param line the rule's line, 0 when no rule matched
     * @param reason why, in a few words, for the authorization log and the dry run
     * @param arguments the response's arguments for a shell start: {@code priv-lvl}, {@code timeout}, {@code idletime}
     */
    public record Decision(boolean permitted, int line, String reason, List<String> arguments) {}

    private record Rule(
            int line,
            List<String> users,
            List<String> groups,
            boolean everyone,
            List<Pattern> devices,
            boolean deny,
            CommandSet commands,
            List<String> arguments) {

        boolean matches(String user, Collection<String> userGroups, String device) {
            boolean who = everyone || users.contains(user);
            for (int i = 0; !who && i < groups.size(); i++) {
                for (String g : userGroups) {
                    if (g.equalsIgnoreCase(groups.get(i))) {
                        who = true;
                        break;
                    }
                }
            }
            if (!who) {
                return false;
            }
            for (Pattern d : devices) {
                if (d.matcher(device).matches()) {
                    return true;
                }
            }
            return false;
        }
    }

    private record Entry(boolean permit, Pattern pattern) {}

    private record CommandSet(String name, List<Entry> entries) {}

    private static final CommandSet ALL = new CommandSet("all", List.of(new Entry(true, Pattern.compile(".*"))));
    private static final CommandSet NONE_SET = new CommandSet("none", List.of());
    private static final List<Pattern> EVERY_DEVICE = List.of(Pattern.compile(".*"));

    private final List<Rule> rules;

    private TacacsRules(List<Rule> rules) {
        this.rules = List.copyOf(rules);
    }

    public int size() {
        return rules.size();
    }

    /** Reads a rules file; a mistake is reported with its line. */
    public static TacacsRules read(Path file, Predicate<String> knownDevice) {
        try {
            return parse(Files.readString(file, StandardCharsets.UTF_8), file.toString(), knownDevice);
        } catch (IOException e) {
            throw new ConfigException("tacacs.rules: cannot read " + file + ": " + e.getMessage());
        }
    }

    /**
     * Parses rules.
     *
     * @param knownDevice whether a NAS entry of that name exists: a name in {@code devices} that is neither a device
     *     group nor a pattern must be one; {@code d -> true} where the entries are not known (a dry run)
     */
    public static TacacsRules parse(String text, String source, Predicate<String> knownDevice) {
        Map<String, List<Pattern>> deviceGroups = new LinkedHashMap<>();
        Map<String, CommandSet> sets = new LinkedHashMap<>();
        List<Object[]> pending = new ArrayList<>(); // rules, parsed once every group and set is known
        String[] lines = text.split("\r?\n", -1);
        CommandSet open = null;
        for (int n = 1; n <= lines.length; n++) {
            String raw = lines[n - 1];
            String line = withoutComment(raw);
            if (line.isBlank()) {
                continue;
            }
            boolean indented = Character.isWhitespace(raw.charAt(0));
            String[] words = line.trim().split("\\s+");
            if (indented) {
                if (open == null) {
                    throw problem(source, n, "an indented line belongs under 'commands <name>'");
                }
                open.entries().add(entry(source, n, line.trim()));
                continue;
            }
            open = null;
            switch (words[0]) {
                case "devices" -> {
                    if (words.length < 3) {
                        throw problem(source, n, "devices <name> <NAS entry or pattern>...");
                    }
                    List<Pattern> patterns = new ArrayList<>();
                    for (int i = 2; i < words.length; i++) {
                        patterns.add(glob(words[i]));
                    }
                    if (deviceGroups.putIfAbsent(words[1], List.copyOf(patterns)) != null) {
                        throw problem(source, n, "device group " + words[1] + " defined twice");
                    }
                }
                case "commands" -> {
                    if (words.length != 2 || words[1].equals("all") || words[1].equals("none")) {
                        throw problem(source, n, "commands <name>, then indented permit or deny lines");
                    }
                    open = new CommandSet(words[1], new ArrayList<>());
                    if (sets.putIfAbsent(words[1], open) != null) {
                        throw problem(source, n, "command set " + words[1] + " defined twice");
                    }
                }
                default -> pending.add(new Object[] {n, words});
            }
        }
        List<Rule> rules = new ArrayList<>();
        for (Object[] p : pending) {
            rules.add(rule(source, (Integer) p[0], (String[]) p[1], deviceGroups, sets, knownDevice));
        }
        return new TacacsRules(rules);
    }

    private static Rule rule(
            String source,
            int n,
            String[] words,
            Map<String, List<Pattern>> deviceGroups,
            Map<String, CommandSet> sets,
            Predicate<String> knownDevice) {
        List<String> users = new ArrayList<>();
        List<String> groups = new ArrayList<>();
        boolean everyone = false;
        for (String who : words[0].split(",")) {
            if (who.equals("*")) {
                everyone = true;
            } else if (who.startsWith("group:")) {
                if (who.length() == 6) {
                    throw problem(source, n, "group: needs the group's name");
                }
                groups.add(who.substring(6));
            } else if (!who.isEmpty() && !who.contains("=")) {
                users.add(who);
            } else {
                throw problem(source, n, "a rule starts with its users: names, group:<name> or *");
            }
        }
        List<Pattern> devices = EVERY_DEVICE;
        boolean deny = false;
        CommandSet commands = NONE_SET;
        List<String> arguments = new ArrayList<>();
        for (int i = 1; i < words.length; i++) {
            String word = words[i];
            if (word.equals("deny")) {
                deny = true;
                continue;
            }
            int eq = word.indexOf('=');
            if (eq <= 0 || eq == word.length() - 1) {
                throw problem(source, n, "expected name=value or deny, got " + word);
            }
            String key = word.substring(0, eq);
            String value = word.substring(eq + 1);
            switch (key) {
                case "devices" -> devices = devices(source, n, value, deviceGroups, knownDevice);
                case "commands" -> {
                    commands = switch (value) {
                        case "all" -> ALL;
                        case "none" -> NONE_SET;
                        default -> sets.get(value);
                    };
                    if (commands == null) {
                        throw problem(source, n, "no command set " + value);
                    }
                }
                case "priv-lvl" -> arguments.add("priv-lvl=" + number(source, n, key, value, 15));
                case "timeout", "idletime" ->
                    arguments.add(key + "=" + number(source, n, key, value, Integer.MAX_VALUE));
                default -> throw problem(source, n, "unknown setting " + key);
            }
        }
        if (deny && (commands != NONE_SET || !arguments.isEmpty())) {
            throw problem(source, n, "a deny rule grants nothing: leave out commands, priv-lvl, timeout, idletime");
        }
        return new Rule(n, List.copyOf(users), List.copyOf(groups), everyone, devices, deny, commands, arguments);
    }

    private static List<Pattern> devices(
            String source,
            int n,
            String value,
            Map<String, List<Pattern>> deviceGroups,
            Predicate<String> knownDevice) {
        List<Pattern> patterns = new ArrayList<>();
        for (String name : value.split(",")) {
            List<Pattern> group = deviceGroups.get(name);
            if (group != null) {
                patterns.addAll(group);
            } else if (name.contains("*") || knownDevice.test(name)) {
                patterns.add(glob(name));
            } else {
                throw problem(source, n, name + " is neither a device group nor a NAS entry");
            }
        }
        return List.copyOf(patterns);
    }

    private static int number(String source, int n, String key, String value, int max) {
        try {
            int v = Integer.parseInt(value);
            if (v >= 0 && v <= max) {
                return v;
            }
        } catch (NumberFormatException e) {
            // reported below
        }
        throw problem(source, n, key + ": a number from 0 to " + max + ", got " + value);
    }

    private static Entry entry(String source, int n, String line) {
        int space = line.indexOf(' ');
        String verb = space < 0 ? line : line.substring(0, space);
        if (space < 0 || !(verb.equals("permit") || verb.equals("deny"))) {
            throw problem(source, n, "permit <pattern> or deny <pattern>");
        }
        String pattern = line.substring(space + 1).trim();
        try {
            return new Entry(verb.equals("permit"), Pattern.compile(pattern));
        } catch (PatternSyntaxException e) {
            throw problem(source, n, "pattern " + pattern + ": " + e.getDescription());
        }
    }

    /** A NAS entry name with {@code *} as a wildcard. */
    private static Pattern glob(String name) {
        StringBuilder regex = new StringBuilder();
        for (String part : name.split("\\*", -1)) {
            if (!regex.isEmpty()) {
                regex.append(".*");
            }
            regex.append(Pattern.quote(part));
        }
        return Pattern.compile(regex.toString());
    }

    /** A comment starts with {@code #} at the start of a line or after a space. */
    private static String withoutComment(String line) {
        for (int i = 0; i < line.length(); i++) {
            if (line.charAt(i) == '#' && (i == 0 || Character.isWhitespace(line.charAt(i - 1)))) {
                return line.substring(0, i);
            }
        }
        return line;
    }

    private static ConfigException problem(String source, int line, String message) {
        return new ConfigException("tacacs.rules " + source + " line " + line + ": " + message);
    }

    /**
     * Decides an authorization request.
     *
     * @param groups the user's groups in the identity stores
     * @param device the NAS entry the request came from
     * @param service the request's {@code service}, {@code null} without one
     * @param cmd the request's {@code cmd}: {@code null} or empty for a shell's start
     * @param cmdArgs its {@code cmd-arg}s in order
     */
    public Decision decide(
            String user, Collection<String> groups, String device, String service, String cmd, List<String> cmdArgs) {
        Rule rule = null;
        for (Rule r : rules) {
            if (r.matches(user, groups, device)) {
                rule = r;
                break;
            }
        }
        if (rule == null) {
            return new Decision(false, 0, "no rule matches", List.of());
        }
        if (rule.deny()) {
            return new Decision(false, rule.line(), "denied by line " + rule.line(), List.of());
        }
        if (!"shell".equals(service)) {
            return new Decision(false, rule.line(), "service " + service + " is not authorized", List.of());
        }
        if (cmd == null || cmd.isEmpty()) {
            return new Decision(true, rule.line(), "shell by line " + rule.line(), rule.arguments());
        }
        String commandLine = commandLine(cmd, cmdArgs);
        for (Entry e : rule.commands().entries()) {
            if (e.pattern().matcher(commandLine).matches()) {
                return new Decision(
                        e.permit(),
                        rule.line(),
                        (e.permit() ? "permitted" : "denied") + " by "
                                + rule.commands().name() + " of line " + rule.line(),
                        List.of());
            }
        }
        return new Decision(
                false,
                rule.line(),
                "no pattern of " + rule.commands().name() + " (line " + rule.line() + ") matches",
                List.of());
    }

    /** {@code cmd} and its arguments joined by spaces, a trailing {@code <cr>} (the end of the line) left out. */
    static String commandLine(String cmd, List<String> args) {
        StringBuilder line = new StringBuilder(cmd);
        int end = args.size();
        if (end > 0 && args.get(end - 1).toLowerCase(Locale.ROOT).equals("<cr>")) {
            end--;
        }
        for (int i = 0; i < end; i++) {
            line.append(' ').append(args.get(i));
        }
        return line.toString();
    }
}

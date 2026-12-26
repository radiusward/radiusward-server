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
    public record Decision(
            boolean permitted, int line, String reason, List<String> arguments, String commandSet, String pattern) {

        Decision(boolean permitted, int line, String reason, List<String> arguments) {
            this(permitted, line, reason, arguments, null, null);
        }
    }

    /**
     * A rule as written, for showing (ADR 0080): its line, users and devices as in the file ({@code *}: every device),
     * whether it denies, its command set and its shell arguments.
     */
    public record RuleView(
            int line, String users, String devices, boolean deny, String commands, List<String> arguments) {}

    /** A device group as written: its line and members (NAS entry names, {@code *} as a wildcard). */
    public record DeviceGroup(String name, int line, List<String> members) {}

    /** A command set as written: its line and its permit and deny lines in order. */
    public record CommandSetView(String name, int line, List<EntryView> entries) {}

    /** One line of a command set: permit or deny, and the pattern as written. */
    /** One line of a command set as written; {@code note}: its comment ({@code # …}), {@code null} without. */
    public record EntryView(int line, boolean permit, String pattern, String note) {}

    private record Rule(
            int line,
            List<String> users,
            List<String> groups,
            boolean everyone,
            List<Pattern> devices,
            boolean deny,
            CommandSet commands,
            List<String> arguments,
            String usersText,
            String devicesText) {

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

    private record Entry(boolean permit, Pattern pattern, int line, String note) {}

    private record CommandSet(String name, List<Entry> entries, int line) {}

    private static final CommandSet ALL =
            new CommandSet("all", List.of(new Entry(true, Pattern.compile(".*"), 0, null)), 0);
    private static final CommandSet NONE_SET = new CommandSet("none", List.of(), 0);
    private static final List<Pattern> EVERY_DEVICE = List.of(Pattern.compile(".*"));

    private final List<Rule> rules;

    private final List<DeviceGroup> deviceGroups;

    private final List<CommandSet> commandSets;

    private TacacsRules(List<Rule> rules) {
        this(rules, List.of(), List.of());
    }

    private TacacsRules(List<Rule> rules, List<DeviceGroup> deviceGroups, List<CommandSet> commandSets) {
        this.rules = List.copyOf(rules);
        this.deviceGroups = List.copyOf(deviceGroups);
        this.commandSets = List.copyOf(commandSets);
    }

    /** The rules as written, in order. */
    public List<RuleView> rules() {
        return rules.stream()
                .map(r -> new RuleView(
                        r.line(),
                        r.usersText(),
                        r.devicesText(),
                        r.deny(),
                        r.commands().name(),
                        r.arguments()))
                .toList();
    }

    public List<DeviceGroup> deviceGroups() {
        return deviceGroups;
    }

    public List<CommandSetView> commandSets() {
        return commandSets.stream()
                .map(c -> new CommandSetView(
                        c.name(),
                        c.line(),
                        c.entries().stream()
                                .map(e -> new EntryView(
                                        e.line(), e.permit(), e.pattern().pattern(), e.note()))
                                .toList()))
                .toList();
    }

    /**
     * Whether anybody may start a shell on {@code device} (a NAS entry name): some rule that is not a deny names it, by
     * a device group, its name or a pattern, or names every device. One nobody may use is in no group by mistake, as
     * a rule that names it would otherwise say.
     */
    public boolean anyonePermittedOn(String device) {
        for (Rule r : rules) {
            if (!r.deny()) {
                for (Pattern d : r.devices()) {
                    if (d.matcher(device).matches()) {
                        return true;
                    }
                }
            }
        }
        return false;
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
        List<DeviceGroup> groupsAsWritten = new ArrayList<>();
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
                open.entries().add(entry(source, n, line.trim(), comment(raw)));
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
                    groupsAsWritten.add(new DeviceGroup(
                            words[1], n, List.of(java.util.Arrays.copyOfRange(words, 2, words.length))));
                }
                case "commands" -> {
                    if (words.length != 2 || words[1].equals("all") || words[1].equals("none")) {
                        throw problem(source, n, "commands <name>, then indented permit or deny lines");
                    }
                    open = new CommandSet(words[1], new ArrayList<>(), n);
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
        List<CommandSet> setsAsWritten = sets.values().stream()
                .map(c -> new CommandSet(c.name(), List.copyOf(c.entries()), c.line()))
                .toList();
        return new TacacsRules(rules, groupsAsWritten, setsAsWritten);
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
        String devicesText = "*";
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
                case "devices" -> {
                    devices = devices(source, n, value, deviceGroups, knownDevice);
                    devicesText = value;
                }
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
        return new Rule(
                n,
                List.copyOf(users),
                List.copyOf(groups),
                everyone,
                devices,
                deny,
                commands,
                List.copyOf(arguments),
                words[0],
                devicesText);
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

    private static Entry entry(String source, int n, String line, String note) {
        int space = line.indexOf(' ');
        String verb = space < 0 ? line : line.substring(0, space);
        if (space < 0 || !(verb.equals("permit") || verb.equals("deny"))) {
            throw problem(source, n, "permit <pattern> or deny <pattern>");
        }
        String pattern = line.substring(space + 1).trim();
        try {
            return new Entry(verb.equals("permit"), Pattern.compile(pattern), n, note);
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

    /** The comment of {@code line}, without its {@code #}; {@code null} when it has none or an empty one. */
    static String comment(String line) {
        String code = withoutComment(line);
        if (code.length() == line.length()) {
            return null;
        }
        String note = line.substring(code.length() + 1).trim();
        return note.isEmpty() ? null : note;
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
                        List.of(),
                        rule.commands().name(),
                        e.pattern().pattern());
            }
        }
        return new Decision(
                false,
                rule.line(),
                "no pattern of " + rule.commands().name() + " (line " + rule.line() + ") matches",
                List.of(),
                rule.commands().name(),
                null);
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
     * key}, {@code community} and the like (past an encryption type or algorithm) is {@code <hidden>}. Neither traces nor
     * the authentication log keep secrets; the rules match the command as the device sent it.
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

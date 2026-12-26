/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static io.radiusward.server.UserItems.text;

import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.EditableStore.StoredUser;
import io.radiusward.auth.MacAddress;
import io.radiusward.radius.dictionary.Dictionary;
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
import java.util.Set;
import java.util.regex.Pattern;

/**
 * A user as the users API's body describes it (ADR 0083), checked field by field: 422 with every problem at once. The
 * API writes only what it checked: a password as {@code NT-Password} or bcrypt, never in cleartext; the check items it
 * knows ({@link #MANAGED}); reply items the dictionary knows. Other check items a user has stay as they are.
 */
final class UserForm {

    /** A user's name: what a NAS sends as User-Name, a MAC address for a device. */
    static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._@:+-]{0,252}");

    /** A group's name, as a user's groups and the groups API take it. */
    static final Pattern GROUP = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,63}");

    /** Check items the API writes; any other a user has stays as it is. */
    static final Set<String> MANAGED = Set.of("auth-type", "expiration", "login-time", "simultaneous-use", "pool-name");

    /** How the {@code Expiration} check item is written: the end of the day given, as the server reads it. */
    private static final DateTimeFormatter EXPIRATION =
            DateTimeFormatter.ofPattern("MMM d yyyy HH:mm:ss", Locale.ENGLISH);

    private UserForm() {}

    /** What a write stores: the user, whether its password rows stay, the password generated for it. */
    record Written(StoredUser user, boolean keepPassword, String generated) {}

    /** Whether an item is one the API writes for a user: {@link #MANAGED}, any case. */
    static boolean isManaged(AttributeItem i) {
        return MANAGED.contains(i.attribute().toLowerCase(Locale.ROOT));
    }

    /**
     * The user {@code body} describes; {@code before}: as it is, for a change (its other check items kept); {@code
     * creating}: a password is required unless it logs in with a certificate or by its MAC address.
     */
    static Written of(Map<String, Object> body, String name, StoredUser before, boolean creating, Dictionary dictionary)
            throws ConfigWrites.Refused {
        List<ConfigWrites.Problem> problems = new ArrayList<>();
        if (creating && (name.isEmpty() || !NAME.matcher(name).matches())) {
            problems.add(new ConfigWrites.Problem("name", "letters, digits and . _ @ : + -, at most 253"));
        }
        String fullName = text(body, "fullName");
        if (fullName.length() > 200 || fullName.chars().anyMatch(Character::isISOControl)) {
            problems.add(new ConfigWrites.Problem("fullName", "at most 200 characters, on one line"));
        }
        List<String> groups = groups(body, problems);
        // the password
        String logsIn = text(body, "logsInWith").isEmpty() ? "password" : text(body, "logsInWith");
        String password = text(body, "password");
        boolean generate = "true".equals(text(body, "generatePassword"));
        String worksWith = text(body, "passwordWorksWith").isEmpty() ? "peap" : text(body, "passwordWorksWith");
        if (!Set.of("password", "certificate", "mac").contains(logsIn)) {
            problems.add(new ConfigWrites.Problem("logsInWith", "password, certificate or mac"));
        }
        if (logsIn.equals("mac") && !MacAddress.is(name)) {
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
        boolean hasOne =
                before != null && !UserJson.passwordKind(before.checks()).equals("none");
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
                        "expiration", "a day as 2027-03-31: the user may log in until its end"));
            }
        }
        UserItems.limits(body, checks, problems);
        // reply items: the dictionary's attributes, with =, := or +=
        List<AttributeItem> replies = UserItems.replies(
                body, dictionary, problems, i -> isManaged(i) || i.isPassword() ? " is a check item" : null);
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
                    .filter(i -> !isManaged(i) && !i.isPassword())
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

    /** {@code groups}, comma-separated, in their order: each a group's name, none twice, at most 20. */
    private static List<String> groups(Map<String, Object> body, List<ConfigWrites.Problem> problems) {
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
        return groups;
    }
}

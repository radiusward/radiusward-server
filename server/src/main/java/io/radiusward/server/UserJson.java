/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.EditableStore.StoredGroup;
import io.radiusward.auth.EditableStore.StoredUser;
import io.radiusward.auth.MacAddress;
import io.radiusward.auth.SearchableStore;
import io.radiusward.common.management.JsonWriter;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.List;
import java.util.Locale;

/** Users, groups and a directory's people as the users API shows them (ADR 0083): never a password or its hash. */
final class UserJson {

    /** How an {@code Expiration} check item is read back: with a time or without, as one may be written by hand. */
    private static final DateTimeFormatter EXPIRATION_READ =
            DateTimeFormatter.ofPattern("MMM d yyyy[ HH:mm[:ss]]", Locale.ENGLISH);

    /** The check items both a user and a group show as fields, by field. */
    private static final String[][] LIMITS = {
        {"loginTime", "Login-Time"}, {"simultaneousUse", "Simultaneous-Use"}, {"poolName", "Pool-Name"}
    };

    private UserJson() {}

    /** A user: which kind of password it has, never the password or its hash. */
    static void user(JsonWriter json, StoredUser u) {
        json.field("name", u.name())
                .field("device", MacAddress.is(u.name()))
                .field("fullName", u.fullName())
                .field("groups", String.join(", ", u.groups()))
                .field("password", passwordKind(u.checks()))
                .field(
                        "disabled",
                        u.checks().stream()
                                .anyMatch(i -> i.attribute().equalsIgnoreCase("Auth-Type")
                                        && i.value().equalsIgnoreCase("Reject")));
        String expiration = UserItems.value(u.checks(), "Expiration");
        if (expiration != null) {
            LocalDate day = day(expiration);
            json.field("expiration", day == null ? expiration : day.toString());
        }
        limits(json, u.checks());
        json.field(
                "logsInWith",
                logsInByMac(u) ? "mac" : passwordKind(u.checks()).equals("none") ? "certificate" : "password");
        json.field("replies", UserItems.lines(u.replies()));
        List<AttributeItem> others = u.checks().stream()
                .filter(i -> !UserForm.isManaged(i) && !i.isPassword())
                .toList();
        if (!others.isEmpty()) {
            json.field("otherChecks", UserItems.lines(others)); // written by hand: kept, not changed here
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

    /** A group: its fields, the items it does not write apart, its members and version. */
    static void group(JsonWriter json, StoredGroup g) {
        json.field("name", g.name());
        String vlan = UserItems.value(g.replies(), "Tunnel-Private-Group-Id");
        if (vlan != null) {
            json.field("vlan", vlan);
        }
        limits(json, g.checks());
        String timeout = UserItems.value(g.replies(), "Session-Timeout");
        if (timeout != null) {
            json.field("sessionTimeout", timeout);
        }
        json.field(
                "onlyWhen",
                UserItems.lines(g.checks().stream()
                        .filter(i -> GroupForm.COMPARISONS.contains(i.op()))
                        .toList()));
        json.field(
                "replies",
                UserItems.lines(g.replies().stream()
                        .filter(i ->
                                !GroupForm.GROUP_REPLIES.contains(i.attribute().toLowerCase(Locale.ROOT)))
                        .toList()));
        List<AttributeItem> others =
                g.checks().stream().filter(i -> !GroupForm.written(i)).toList();
        if (!others.isEmpty()) {
            json.field("otherChecks", UserItems.lines(others));
        }
        json.field("members", g.members());
        if (g.changed() != null) {
            json.field("changed", g.changed().toString());
        }
        json.field("version", g.version());
    }

    /** One of a directory's people (read-only). */
    static void found(JsonWriter json, SearchableStore.Found f) {
        json.field("name", f.name())
                .field("fullName", f.fullName())
                .field("principal", f.principal())
                .field("dn", f.dn())
                .field("groups", String.join(", ", f.groups()))
                .field("enabled", f.enabled());
    }

    private static void limits(JsonWriter json, List<AttributeItem> checks) {
        for (String[] f : LIMITS) {
            String v = UserItems.value(checks, f[1]);
            if (v != null) {
                json.field(f[0], v);
            }
        }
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
            } else if (i.isPassword() && kind.equals("none")) {
                kind = "other";
            }
        }
        return kind;
    }

    /**
     * Whether {@code u} logs in by its MAC address alone: {@code Auth-Type := Accept}, or, disabled, a MAC-named user
     * with {@code Auth-Type := Reject} and no password (a device disabled stays a device).
     */
    static boolean logsInByMac(StoredUser u) {
        String authType = UserItems.value(u.checks(), "Auth-Type");
        if ("Accept".equalsIgnoreCase(authType)) {
            return true;
        }
        return "Reject".equalsIgnoreCase(authType)
                && MacAddress.is(u.name())
                && passwordKind(u.checks()).equals("none");
    }

    private static LocalDate day(String expiration) {
        try {
            return LocalDate.parse(expiration.trim(), EXPIRATION_READ);
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}

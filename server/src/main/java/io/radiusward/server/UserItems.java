/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.ItemParser;
import io.radiusward.radius.dictionary.Dictionary;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;

/**
 * What the users API's forms for users and groups share (ADR 0083): a body's fields, items written one a line as the
 * users file writes them, the three check items both write (allowed hours, devices at once, address pool) and the
 * rules every reply item follows.
 */
final class UserItems {

    /** The operators a reply item takes. */
    static final Set<String> REPLY_OPS = Set.of("=", ":=", "+=");

    private UserItems() {}

    /** A body's field as text, stripped; {@code ""} when it is missing or not a string. */
    static String text(Map<String, Object> body, String key) {
        Object v = body.get(key);
        return v instanceof String s ? s.strip() : "";
    }

    /** The value of the first of {@code items} named {@code attribute}, any case; {@code null} without one. */
    static String value(List<AttributeItem> items, String attribute) {
        return items.stream()
                .filter(i -> i.attribute().equalsIgnoreCase(attribute))
                .map(AttributeItem::value)
                .findFirst()
                .orElse(null);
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

    /** Items written one a line, as the users file writes them; a problem for {@code field} when they do not parse. */
    static List<AttributeItem> items(Map<String, Object> body, String field, List<ConfigWrites.Problem> problems) {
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

    /**
     * {@code Login-Time}, {@code Simultaneous-Use} and {@code Pool-Name} from {@code loginTime}, {@code simultaneousUse}
     * and {@code poolName}, into {@code checks}; a problem for each that is not one.
     */
    static void limits(Map<String, Object> body, List<AttributeItem> checks, List<ConfigWrites.Problem> problems) {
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
    }

    /**
     * The reply items of {@code replies}: each with {@code =}, {@code :=} or {@code +=}, not one {@code refused} names a
     * reason for (what follows the attribute's name in the problem), and an attribute of the dictionary.
     */
    static List<AttributeItem> replies(
            Map<String, Object> body,
            Dictionary dictionary,
            List<ConfigWrites.Problem> problems,
            Function<AttributeItem, String> refused) {
        List<AttributeItem> out = new ArrayList<>();
        for (AttributeItem i : items(body, "replies", problems)) {
            String why = null;
            if (!REPLY_OPS.contains(i.op())) {
                why = " " + i.op() + ": a reply item takes =, := or +=";
            } else {
                why = refused.apply(i); // first: the dictionary has no NT-Password or Login-Time to say why for
                if (why == null && dictionary.find(i.attribute()) == null) {
                    why = ": not an attribute of the dictionary";
                }
            }
            if (why == null) {
                out.add(i);
            } else {
                problems.add(new ConfigWrites.Problem("replies", i.attribute() + why));
            }
        }
        return out;
    }
}

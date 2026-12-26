/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static io.radiusward.server.UserItems.text;

import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.EditableStore.StoredGroup;
import io.radiusward.radius.dictionary.Dictionary;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * A group as the users API's body describes it (ADR 0083), checked field by field: 422 with every problem at once. Its
 * check items are allowed hours, devices at once, an address pool and conditions (comparisons with request
 * attributes, so the group applies only to the requests that match); its reply items a VLAN as the three tunnel
 * attributes together, the session time and others the dictionary knows.
 */
final class GroupForm {

    /** Comparisons: a group's conditions, "only when the request matches". */
    static final Set<String> COMPARISONS = Set.of("==", "!=", "<", ">", "<=", ">=", "=~", "!~");

    /** Check items a group's fields write. */
    static final Set<String> GROUP_CHECKS = Set.of("login-time", "simultaneous-use", "pool-name");

    /** Reply items a group's fields write: the VLAN's three, and the session time. */
    static final Set<String> GROUP_REPLIES =
            Set.of("tunnel-type", "tunnel-medium-type", "tunnel-private-group-id", "session-timeout");

    private GroupForm() {}

    /** Whether a check item is one the API writes for a group: a condition or one of {@link #GROUP_CHECKS}. */
    static boolean written(AttributeItem i) {
        return COMPARISONS.contains(i.op())
                || GROUP_CHECKS.contains(i.attribute().toLowerCase(Locale.ROOT));
    }

    /** The group {@code body} describes; {@code before}: as it is, for a change (its other check items kept). */
    static StoredGroup of(
            Map<String, Object> body, String name, StoredGroup before, boolean creating, Dictionary dictionary)
            throws ConfigWrites.Refused {
        List<ConfigWrites.Problem> problems = new ArrayList<>();
        if (creating && !UserForm.GROUP.matcher(name).matches()) {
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
        UserItems.limits(body, checks, problems);
        String timeout = text(body, "sessionTimeout");
        if (!timeout.isEmpty()) {
            if (!timeout.matches("[1-9]\\d{0,6}")) {
                problems.add(new ConfigWrites.Problem("sessionTimeout", "seconds, such as 28800 for 8 hours"));
            } else {
                replies.add(new AttributeItem("Session-Timeout", ":=", timeout));
            }
        }
        for (AttributeItem i : UserItems.items(body, "onlyWhen", problems)) {
            if (!COMPARISONS.contains(i.op())) {
                problems.add(new ConfigWrites.Problem(
                        "onlyWhen",
                        i.attribute() + " " + i.op() + ": a condition compares, with == != < > <= >= =~ or !~"));
            } else if (dictionary.find(i.attribute()) == null) {
                problems.add(
                        new ConfigWrites.Problem("onlyWhen", i.attribute() + ": not an attribute of the dictionary"));
            } else {
                checks.add(i);
            }
        }
        replies.addAll(UserItems.replies(body, dictionary, problems, i -> {
            String a = i.attribute().toLowerCase(Locale.ROOT);
            if (GROUP_REPLIES.contains(a)) {
                return ": set by the VLAN and session time fields";
            }
            return GROUP_CHECKS.contains(a) || i.isPassword() ? " is a check item" : null;
        }));
        if (!problems.isEmpty()) {
            throw new ConfigWrites.Refused(422, problems);
        }
        if (before != null) { // its check items the API does not write stay
            before.checks().stream().filter(i -> !written(i)).forEach(checks::add);
        }
        return new StoredGroup(before == null ? name : before.name(), checks, replies, 0, null, 0);
    }
}

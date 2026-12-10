/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import net.jqwik.api.Arbitraries;
import net.jqwik.api.Arbitrary;
import net.jqwik.api.Combinators;
import net.jqwik.api.ForAll;
import net.jqwik.api.Property;
import net.jqwik.api.Provide;

/** The TACACS+ rules' decisions over generated rules and requests: deny by default, first match, no surprises. */
class TacacsRulesPropertiesTest {

    private static final List<String> USERS = List.of("alice", "bob", "carol");
    private static final List<String> GROUPS = List.of("NetOps", "Helpdesk");
    private static final List<String> DEVICES = List.of("core-1", "core-2", "edge-1");
    private static final List<String> COMMANDS = List.of("show", "ping", "reload", "configure");

    /** One request: user, groups, device and a command (empty: a shell's start). */
    record Request(String user, List<String> groups, String device, String cmd) {}

    @Provide
    Arbitrary<Request> requests() {
        return Combinators.combine(
                        Arbitraries.of(USERS),
                        Arbitraries.of(GROUPS).list().ofMaxSize(2),
                        Arbitraries.of(DEVICES),
                        Arbitraries.of(COMMANDS).injectNull(0.3))
                .as(Request::new);
    }

    @Provide
    Arbitrary<String> rule() {
        Arbitrary<String> who = Arbitraries.oneOf(
                Arbitraries.of(USERS), Arbitraries.of(GROUPS).map(g -> "group:" + g), Arbitraries.just("*"));
        Arbitrary<String> devices = Arbitraries.of("core-*", "edge-1", "*", "core-1,edge-1");
        Arbitrary<String> grants = Arbitraries.of(
                "deny", "priv-lvl=15 commands=all", "priv-lvl=1 commands=show-only", "priv-lvl=7", "commands=all");
        return Combinators.combine(who, devices, grants).as((w, d, g) -> w + " devices=" + d + " " + g);
    }

    @Provide
    Arbitrary<List<String>> rules() {
        return rule().list().ofMaxSize(6);
    }

    private static TacacsRules parse(List<String> rules) {
        return TacacsRules.parse(
                "commands show-only\n  permit show.*\n  deny .*\n" + String.join("\n", rules), "generated", d -> true);
    }

    private static TacacsRules.Decision decide(TacacsRules rules, Request r) {
        return rules.decide(r.user(), r.groups(), r.device(), "shell", r.cmd(), List.of());
    }

    @Property(tries = 300)
    void decidingNeverThrowsAndNamesTheRuleThatDecided(
            @ForAll("rules") List<String> rules, @ForAll("requests") Request request) {
        TacacsRules.Decision d = decide(parse(rules), request);
        assertThat(d.line()).isBetween(0, rules.size() + 3);
        assertThat(d.reason()).isNotBlank();
        if (d.line() == 0) {
            assertThat(d.permitted()).as("deny by default").isFalse();
        }
    }

    @Property(tries = 300)
    void aDenyForEveryoneFirstDeniesEverything(
            @ForAll("rules") List<String> rules, @ForAll("requests") Request request) {
        List<String> denied = new java.util.ArrayList<>(List.of("* deny"));
        denied.addAll(rules);
        assertThat(decide(parse(denied), request).permitted()).isFalse();
    }

    @Property(tries = 300)
    void rulesAfterTheDecidingOneChangeNothing(
            @ForAll("rules") List<String> rules,
            @ForAll("rules") List<String> more,
            @ForAll("requests") Request request) {
        TacacsRules.Decision before = decide(parse(rules), request);
        List<String> longer = new java.util.ArrayList<>(rules);
        longer.addAll(more);
        TacacsRules.Decision after = decide(parse(longer), request);
        if (before.line() > 0) {
            assertThat(after).isEqualTo(before);
        }
    }

    @Property(tries = 300)
    void showOnlyNeverPermitsAnythingButShow(@ForAll("requests") Request request) {
        TacacsRules.Decision d = decide(parse(List.of("* commands=show-only")), request);
        boolean show = request.cmd() == null || request.cmd().equals("show");
        assertThat(d.permitted()).isEqualTo(show);
    }
}

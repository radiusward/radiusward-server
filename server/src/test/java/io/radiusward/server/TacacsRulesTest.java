/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.common.config.ConfigException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The TACACS+ authorization rules ({@code tacacs.rules}, ADR 0070 D2): the format, and how requests are decided. */
class TacacsRulesTest {

    private static final Set<String> NAS = Set.of("core-sw-1", "core-sw-2", "access-1", "access-2", "lab-r1");

    static final String EXAMPLE = """
            # device groups
            devices core     core-sw-1 core-sw-2
            devices access   access-*

            commands show-only
                permit  show .*
                permit  ping .*
                deny    .*            # everything else

            commands no-reload
                deny    reload.*
                permit  .*

            contractor-1      deny
            group:NetOps      devices=core,access  priv-lvl=15  commands=all
            group:Helpdesk    devices=access       priv-lvl=1   commands=show-only  timeout=60
            alice,bob         devices=lab-r1       priv-lvl=15  commands=no-reload  idletime=15
            *                 devices=access       priv-lvl=0
            """;

    private static TacacsRules example() {
        return TacacsRules.parse(EXAMPLE, "example", NAS::contains);
    }

    private static TacacsRules.Decision shell(TacacsRules rules, String user, List<String> groups, String device) {
        return rules.decide(user, groups, device, "shell", "", List.of());
    }

    private static TacacsRules.Decision command(
            TacacsRules rules, String user, List<String> groups, String device, String cmd, String... args) {
        return rules.decide(user, groups, device, "shell", cmd, List.of(args));
    }

    @Test
    void aShellStartGetsTheRulesPrivilegeAndTimers() {
        TacacsRules rules = example();
        assertThat(rules.size()).isEqualTo(5);
        TacacsRules.Decision netops = shell(rules, "carol", List.of("NetOps"), "core-sw-2");
        assertThat(netops.permitted()).isTrue();
        assertThat(netops.line()).isEqualTo(15);
        assertThat(netops.arguments()).containsExactly("priv-lvl=15");
        assertThat(shell(rules, "dave", List.of("helpdesk"), "access-2").arguments())
                .as("group names ignore case")
                .containsExactly("priv-lvl=1", "timeout=60");
        assertThat(shell(rules, "alice", List.of(), "lab-r1").arguments())
                .containsExactly("priv-lvl=15", "idletime=15");
        assertThat(shell(rules, "anyone", List.of(), "access-1").arguments())
                .as("* is everyone")
                .containsExactly("priv-lvl=0");
    }

    @Test
    void commandsArePermittedByTheRulesCommandSet() {
        TacacsRules rules = example();
        assertThat(command(rules, "carol", List.of("NetOps"), "core-sw-1", "reload")
                        .permitted())
                .as("all")
                .isTrue();
        assertThat(command(rules, "dave", List.of("Helpdesk"), "access-1", "show", "running-config", "<cr>")
                        .permitted())
                .as("the trailing <cr> is left out")
                .isTrue();
        TacacsRules.Decision configure =
                command(rules, "dave", List.of("Helpdesk"), "access-1", "configure", "terminal");
        assertThat(configure.permitted()).isFalse();
        assertThat(configure.reason()).isEqualTo("denied by show-only of line 16");
        assertThat(command(rules, "alice", List.of(), "lab-r1", "reload", "in", "5")
                        .permitted())
                .isFalse();
        assertThat(command(rules, "alice", List.of(), "lab-r1", "show", "version")
                        .permitted())
                .isTrue();
        TacacsRules.Decision none = command(rules, "eve", List.of(), "access-1", "show", "version");
        assertThat(none.permitted()).as("a rule without commands grants none").isFalse();
        assertThat(none.reason()).isEqualTo("no pattern of none (line 18) matches");
    }

    @Test
    void theFirstMatchingRuleDecidesAndNoneDenies() {
        TacacsRules rules = example();
        TacacsRules.Decision contractor = shell(rules, "contractor-1", List.of("NetOps"), "core-sw-1");
        assertThat(contractor.permitted()).as("denied before the group's rule").isFalse();
        assertThat(contractor.reason()).isEqualTo("denied by line 14");
        TacacsRules.Decision nobody = shell(rules, "eve", List.of(), "core-sw-1");
        assertThat(nobody.permitted()).isFalse();
        assertThat(nobody.line()).isZero();
        assertThat(nobody.reason()).isEqualTo("no rule matches");
        assertThat(shell(rules, "carol", List.of("NetOps"), "lab-r1").permitted())
                .as("NetOps does not reach the lab")
                .isFalse();
        assertThat(shell(TacacsRules.NONE, "carol", List.of("NetOps"), "core-sw-1")
                        .permitted())
                .isFalse();
    }

    @Test
    void onlyTheShellServiceIsAuthorized() {
        TacacsRules.Decision ppp = example().decide("carol", List.of("NetOps"), "core-sw-1", "ppp", null, List.of());
        assertThat(ppp.permitted()).isFalse();
        assertThat(ppp.reason()).isEqualTo("service ppp is not authorized");
        assertThat(example()
                        .decide("carol", List.of("NetOps"), "core-sw-1", null, null, List.of())
                        .permitted())
                .isFalse();
    }

    @Test
    void mistakesAreReportedWithTheirLine() {
        assertProblem("    permit .*", "line 1: an indented line belongs under 'commands <name>'");
        assertProblem("devices core", "line 1: devices <name> <NAS entry or pattern>...");
        assertProblem("devices a x\ndevices a y", "line 2: device group a defined twice");
        assertProblem("commands all", "commands <name>, then indented permit or deny lines");
        assertProblem("commands s\n  permit .*\ncommands s", "line 3: command set s defined twice");
        assertProblem("commands s\n  allow .*", "line 2: permit <pattern> or deny <pattern>");
        assertProblem("commands s\n  permit (", "line 2: pattern (: Unclosed group");
        assertProblem("alice devices=nowhere", "line 1: nowhere is neither a device group nor a NAS entry");
        assertProblem("alice commands=missing", "line 1: no command set missing");
        assertProblem("alice priv-lvl=16", "line 1: priv-lvl: a number from 0 to 15, got 16");
        assertProblem("alice timeout=-1", "line 1: timeout: a number from 0 to");
        assertProblem("alice color=red", "line 1: unknown setting color");
        assertProblem("alice priv-lvl", "line 1: expected name=value or deny, got priv-lvl");
        assertProblem("alice deny priv-lvl=15", "line 1: a deny rule grants nothing");
        assertProblem("group: priv-lvl=1", "line 1: group: needs the group's name");
        assertProblem("alice,,bob priv-lvl=1", "line 1: a rule starts with its users");
    }

    private static void assertProblem(String text, String message) {
        assertThatThrownBy(() -> TacacsRules.parse(text, "f", NAS::contains))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("tacacs.rules f")
                .hasMessageContaining(message);
    }

    @Test
    void devicesNeedNotBeKnownForADryRun() {
        TacacsRules rules = TacacsRules.parse("alice devices=router-9 priv-lvl=15", "dry", d -> true);
        assertThat(shell(rules, "alice", List.of(), "router-9").permitted()).isTrue();
    }

    @Test
    void aGlobMatchesNamesOnlyAsAWhole() {
        TacacsRules rules = TacacsRules.parse("alice devices=core.sw-* priv-lvl=1", "f", d -> false);
        assertThat(shell(rules, "alice", List.of(), "core.sw-7").permitted()).isTrue();
        assertThat(shell(rules, "alice", List.of(), "coreXsw-7").permitted())
                .as("the dot is a dot")
                .isFalse();
        assertThat(shell(rules, "alice", List.of(), "my-core.sw-7").permitted()).isFalse();
    }

    @Test
    void theCommandLineIsCommandAndArgumentsJoined() {
        assertThat(TacacsRules.commandLine("show", List.of("ip", "route", "<CR>")))
                .isEqualTo("show ip route");
        assertThat(TacacsRules.commandLine("reload", List.of())).isEqualTo("reload");
        assertThat(TacacsRules.commandLine("echo", List.of("<cr>", "x")))
                .as("only a trailing one")
                .isEqualTo("echo <cr> x");
    }

    @Test
    void aFileIsReadAndAMissingOneReported(@TempDir Path dir) throws Exception {
        Path file = Files.writeString(dir.resolve("tacacs.rules"), EXAMPLE);
        assertThat(TacacsRules.read(file, NAS::contains).size()).isEqualTo(5);
        assertThatThrownBy(() -> TacacsRules.read(dir.resolve("missing"), NAS::contains))
                .isInstanceOf(ConfigException.class)
                .hasMessageContaining("cannot read");
    }

    @Test
    void theRulesAreKeptAsWrittenForShowingWithWhatDecidedACommand() { // ADR 0080
        String text = """
                devices lab      local
                devices aps      harbour-*

                commands show-only
                    deny    show (running-config|tech-support).*   # secrets in the configuration
                    permit  show(\\s+.*)?
                    deny    .*      #   everything else
                    permit  x#y     #

                contractor-1      deny
                group:netops      devices=lab,aps  priv-lvl=15  commands=all
                group:helpdesk    devices=aps      priv-lvl=1   commands=show-only  timeout=60
                """;
        TacacsRules rules = TacacsRules.parse(text, "t", d -> true);
        assertThat(rules.deviceGroups())
                .containsExactly(
                        new TacacsRules.DeviceGroup("lab", 1, java.util.List.of("local")),
                        new TacacsRules.DeviceGroup("aps", 2, java.util.List.of("harbour-*")));
        assertThat(rules.commandSets()).hasSize(1);
        TacacsRules.CommandSetView set = rules.commandSets().getFirst();
        assertThat(set.name()).isEqualTo("show-only");
        assertThat(set.line()).isEqualTo(4);
        assertThat(set.entries())
                .containsExactly(
                        new TacacsRules.EntryView(
                                5, false, "show (running-config|tech-support).*", "secrets in the configuration"),
                        new TacacsRules.EntryView(6, true, "show(\\s+.*)?", null),
                        new TacacsRules.EntryView(7, false, ".*", "everything else"),
                        new TacacsRules.EntryView(8, true, "x#y", null));
        assertThat(rules.rules())
                .containsExactly(
                        new TacacsRules.RuleView(10, "contractor-1", "*", true, "none", java.util.List.of()),
                        new TacacsRules.RuleView(
                                11, "group:netops", "lab,aps", false, "all", java.util.List.of("priv-lvl=15")),
                        new TacacsRules.RuleView(
                                12,
                                "group:helpdesk",
                                "aps",
                                false,
                                "show-only",
                                java.util.List.of("priv-lvl=1", "timeout=60")));

        TacacsRules.Decision secrets = rules.decide(
                "dave",
                java.util.List.of("Helpdesk"),
                "harbour-ap",
                "shell",
                "show",
                java.util.List.of("running-config"));
        assertThat(secrets.permitted()).isFalse();
        assertThat(secrets.commandSet()).isEqualTo("show-only");
        assertThat(secrets.pattern()).as("the pattern that decided").isEqualTo("show (running-config|tech-support).*");
        TacacsRules.Decision shell =
                rules.decide("dave", java.util.List.of("helpdesk"), "harbour-ap", "shell", "", java.util.List.of());
        assertThat(shell.pattern())
                .as("a shell's start: no command, no pattern")
                .isNull();

        assertThat(rules.anyonePermittedOn("harbour-ap")).isTrue();
        assertThat(rules.anyonePermittedOn("local")).isTrue();
        assertThat(rules.anyonePermittedOn("fw-edge-1"))
                .as("in no group: only the deny rule, which names every device, matches it")
                .isFalse();
    }

    @Test
    void secretsInACommandAreHiddenForTheTraceAndTheLog() {
        assertThat(TacacsRules.withoutSecrets("username bob secret 5 $1$abc"))
                .isEqualTo("username bob secret 5 <hidden>");
        assertThat(TacacsRules.withoutSecrets("enable secret Cl3ar")).isEqualTo("enable secret <hidden>");
        assertThat(TacacsRules.withoutSecrets("snmp-server community PUBLIC RO"))
                .isEqualTo("snmp-server community <hidden> RO");
        assertThat(TacacsRules.withoutSecrets("tacacs-server key 7 0822455D0A16"))
                .isEqualTo("tacacs-server key 7 <hidden>");
        assertThat(TacacsRules.withoutSecrets("snmp-server user u g v3 auth sha AuthPass priv aes 128 PrivPass"))
                .isEqualTo("snmp-server user u g v3 auth sha <hidden> priv aes 128 <hidden>");
        assertThat(TacacsRules.withoutSecrets("Password Topsecret")).isEqualTo("Password <hidden>");
        assertThat(TacacsRules.withoutSecrets("show running-config")).isEqualTo("show running-config");
        assertThat(TacacsRules.withoutSecrets("key")).as("nothing after it").isEqualTo("key");
    }
}

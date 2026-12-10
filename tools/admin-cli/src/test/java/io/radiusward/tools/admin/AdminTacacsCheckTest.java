/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.admin;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code admin tacacs-check}: which TACACS+ rule decides a user, device and command, without a RADIUS server. */
class AdminTacacsCheckTest {

    private static final String RULES = """
            commands show-only
                permit show .*
                deny   .*
            group:NetOps    devices=core-*  priv-lvl=15 commands=all
            group:Helpdesk  priv-lvl=1 commands=show-only timeout=60
            """;

    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    private int run(String... args) {
        out.reset();
        return AdminMain.run(
                args,
                new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    private String out() {
        return out.toString(StandardCharsets.UTF_8).trim();
    }

    @Test
    void itSaysWhichRuleDecides(@TempDir Path dir) throws Exception {
        String rules = Files.writeString(dir.resolve("tacacs.rules"), RULES).toString();
        assertThat(run("tacacs-check", "--rules", rules, "--user", "dave", "--groups", "Helpdesk", "--device", "sw-9"))
                .isEqualTo(AdminMain.EXIT_OK);
        assertThat(out()).isEqualTo("PERMIT shell by line 5 priv-lvl=1 timeout=60");
        assertThat(run(
                        "tacacs-check",
                        "--rules",
                        rules,
                        "--user",
                        "dave",
                        "--groups",
                        "Helpdesk",
                        "--device",
                        "sw-9",
                        "--command",
                        "configure terminal"))
                .isEqualTo(AdminMain.EXIT_DENIED);
        assertThat(out()).isEqualTo("DENY denied by show-only of line 5");
        assertThat(run(
                        "tacacs-check",
                        "--rules",
                        rules,
                        "--user",
                        "carol",
                        "--groups",
                        "Ops, NetOps",
                        "--device",
                        "core-1",
                        "--command",
                        "reload"))
                .isEqualTo(AdminMain.EXIT_OK);
        assertThat(out()).isEqualTo("PERMIT permitted by all of line 4");
        assertThat(run("tacacs-check", "--rules", rules, "--user", "eve", "--device", "core-1"))
                .isEqualTo(AdminMain.EXIT_DENIED);
        assertThat(out()).isEqualTo("DENY no rule matches");
    }

    @Test
    void mistakesAreReported(@TempDir Path dir) throws Exception {
        assertThat(run("tacacs-check", "--user", "dave", "--device", "x")).isEqualTo(AdminMain.EXIT_USAGE);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("admin: --rules is required");
        String broken = Files.writeString(dir.resolve("broken.rules"), "dave color=red\n")
                .toString();
        assertThat(run("tacacs-check", "--rules", broken, "--user", "dave", "--device", "x"))
                .isEqualTo(AdminMain.EXIT_FAILED);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("line 1: unknown setting color");
    }
}

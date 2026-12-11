/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.embedded.ClientCertificate;
import io.radiusward.embedded.EmbeddedRadiusward;
import io.radiusward.export.TacacsRecord;
import io.radiusward.testing.images.TestImages;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.Container;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.utility.MountableFile;

/**
 * Independent TACACS+ clients ({@code testing/tacacs-client}) against a whole radiusward (ADR 0070): Ansible's
 * {@code tacacs_plus} (Python) over plain TACACS+, and a program on {@code gotacacs} (Go) over TLS 1.3 (RFC 9887) and
 * plain. Logins, command authorization by the rules, and accounting committed by the cluster. Skipped where Docker is
 * missing, a failure where it is required.
 */
@Epic("TACACS+")
@Feature("Interop with independent clients")
@Link(name = "ADR 0070", url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0070-tacacs-plus.md")
class TacacsInteropIT {

    private static final String KEY = "interop-key";
    /** The name the throwaway CA puts on the RADIUS server's certificate. */
    private static final String SERVER_NAME = "radiusward.embedded";

    @TempDir
    static Path dir;

    private static GenericContainer<?> clients;
    private static EmbeddedRadiusward radius;

    @BeforeAll
    static void start() throws Exception {
        DockerRequirement.check(
                DockerClientFactory.instance().isDockerAvailable(), Boolean.getBoolean("radiusward.require.docker"));
        clients = new GenericContainer<>(TestImages.image("tacacs-client"))
                .withExtraHost("host.docker.internal", "host-gateway");
        clients.start();
        // the container reaches the host from a private address, which one depends on the Docker setup
        radius = EmbeddedRadiusward.builder()
                .setting("server.listen.host", "0.0.0.0")
                .client("loopback", "127.0.0.0/8", KEY)
                .client("ten", "10.0.0.0/8", KEY)
                .client("docker", "172.16.0.0/12", KEY)
                .client("lan", "192.168.0.0/16", KEY)
                .user("alice", "Alice-Passw0rd!")
                .user("dave", "helpdesk")
                .tacacsRules(
                        "commands show-only",
                        "    permit  show .*",
                        "    deny    .*",
                        "alice  priv-lvl=15  commands=all",
                        "dave   priv-lvl=1   commands=show-only")
                .start();

        ClientCertificate device = radius.clientCertificate("interop-switch");
        copy(pem("CERTIFICATE", device.certificate().getEncoded(), radius.ca().getEncoded()), "device.pem");
        copy(pem("PRIVATE KEY", device.key().getEncoded()), "device.key");
        copy(pem("CERTIFICATE", radius.ca().getEncoded()), "ca.pem");
    }

    @AfterAll
    static void stop() {
        if (radius != null) {
            radius.close();
        }
        if (clients != null) {
            clients.stop();
        }
    }

    private static String pem(String type, byte[]... ders) {
        StringBuilder out = new StringBuilder();
        for (byte[] der : ders) {
            out.append("-----BEGIN ")
                    .append(type)
                    .append("-----\n")
                    .append(Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der))
                    .append("\n-----END ")
                    .append(type)
                    .append("-----\n");
        }
        return out.toString();
    }

    private static void copy(String content, String name) throws Exception {
        Path file = Files.writeString(dir.resolve(name), content);
        clients.copyFileToContainer(MountableFile.forHostPath(file), "/work/" + name);
    }

    /** {@code tacplus}: Python's tacacs_plus, plain TACACS+; the answer's lines. */
    private static List<String> python(String... request) throws Exception {
        List<String> command = new ArrayList<>(List.of(
                "tacplus",
                "--host",
                "host.docker.internal",
                "--port",
                Integer.toString(radius.tacacsPort()),
                "--key",
                KEY));
        command.addAll(List.of(request));
        return run(command);
    }

    /** {@code tacacs-tls}: gotacacs over TLS 1.3 with the device's certificate; the answer's lines. */
    private static List<String> goTls(String... request) throws Exception {
        List<String> command = new ArrayList<>(List.of(
                "tacacs-tls",
                "--server",
                "host.docker.internal:" + radius.tacacsTlsPort(),
                "--ca",
                "/work/ca.pem",
                "--cert",
                "/work/device.pem",
                "--key",
                "/work/device.key",
                "--server-name",
                SERVER_NAME));
        command.addAll(List.of(request));
        return run(command);
    }

    /** {@code tacacs-tls} over plain TACACS+. */
    private static List<String> goPlain(String... request) throws Exception {
        List<String> command = new ArrayList<>(
                List.of("tacacs-tls", "--server", "host.docker.internal:" + radius.tacacsPort(), "--secret", KEY));
        command.addAll(List.of(request));
        return run(command);
    }

    private static List<String> run(List<String> command) throws Exception {
        Container.ExecResult r = clients.execInContainer(StandardCharsets.UTF_8, command.toArray(String[]::new));
        assertThat(r.getExitCode())
                .as(String.join(" ", command) + "\n" + r.getStdout() + r.getStderr())
                .isZero();
        return r.getStdout().lines().toList();
    }

    @Test
    void pythonOverPlainTacacs() throws Exception {
        assertThat(python("pap", "alice", "Alice-Passw0rd!")).containsExactly("PASS");
        assertThat(python("pap", "alice", "wrong")).containsExactly("FAIL");
        assertThat(python("chap", "alice", "Alice-Passw0rd!")).containsExactly("PASS");
        assertThat(python("ascii", "dave", "helpdesk")).containsExactly("PASS");

        assertThat(python("author", "alice", "service=shell", "cmd=")).first().isEqualTo("PASS_ADD");
        assertThat(python("author", "alice", "service=shell", "cmd=")).contains("priv-lvl=15");
        assertThat(python("author", "dave", "service=shell", "cmd=show", "cmd-arg=version"))
                .first()
                .isEqualTo("PASS_ADD");
        assertThat(python("author", "dave", "service=shell", "cmd=configure", "cmd-arg=terminal"))
                .first()
                .isEqualTo("FAIL");

        assertThat(python("acct", "start", "alice", "task_id=py-1", "service=shell", "start_time=1765400000"))
                .containsExactly("SUCCESS");
        assertThat(python("acct", "start", "alice", "task_id=py-1", "service=shell", "start_time=1765400000"))
                .as("sent again: a duplicate, acknowledged")
                .containsExactly("SUCCESS");
        List<TacacsRecord> records = await("py-1", 1);
        assertThat(records).extracting(TacacsRecord::type).containsExactly("start");
        assertThat(records.getFirst().user()).isEqualTo("alice");
    }

    @Test
    void goOverTls() throws Exception {
        assertThat(goTls("ascii", "alice", "Alice-Passw0rd!")).containsExactly("PASS");
        assertThat(goTls("ascii", "alice", "wrong")).containsExactly("FAIL");
        assertThat(goTls("ascii", "dave", "helpdesk")).containsExactly("PASS");
        assertThat(goTls("author", "alice", "service=shell", "cmd=")).contains("PASS_ADD", "priv-lvl=15");
        assertThat(goTls("author", "dave", "service=shell", "cmd=reload"))
                .first()
                .isEqualTo("FAIL");

        assertThat(goTls("acct", "start", "dave", "task_id=go-1", "service=shell"))
                .containsExactly("SUCCESS");
        assertThat(goTls("acct", "stop", "dave", "task_id=go-1", "service=shell", "elapsed_time=30"))
                .containsExactly("SUCCESS");
        List<TacacsRecord> records = await("go-1", 2);
        assertThat(records).extracting(TacacsRecord::type).containsExactly("start", "stop");
        assertThat(records.get(1).argument("elapsed_time")).isEqualTo("30");
    }

    @Test
    void goOverPlainTacacs() throws Exception {
        assertThat(goPlain("ascii", "alice", "Alice-Passw0rd!")).containsExactly("PASS");
        // gotacacs 0.5 sends PAP with minor version 0; RFC 8907 §5.4.2 requires 1 for PAP, CHAP and MS-CHAP, and a
        // server answers a mismatch with ERROR (Python's tacacs_plus above sends 1 and passes)
        assertThat(goPlain("pap", "alice", "Alice-Passw0rd!")).containsExactly("ERROR");
        assertThat(goPlain("author", "dave", "service=shell", "cmd=show", "cmd-arg=clock"))
                .first()
                .isEqualTo("PASS_ADD");
        assertThat(goPlain("acct", "watchdog", "alice", "task_id=go-2", "service=shell", "elapsed_time=60"))
                .containsExactly("SUCCESS");
        assertThat(await("go-2", 1)).extracting(TacacsRecord::type).containsExactly("watchdog");
    }

    /** The committed records of one task, once {@code count} of them are there. */
    private static List<TacacsRecord> await(String task, int count) {
        Await.until(
                java.time.Duration.ofSeconds(30),
                count + " records of " + task,
                () -> records(task).size() >= count);
        return records(task);
    }

    private static List<TacacsRecord> records(String task) {
        return radius.tacacsAccounting().stream()
                .filter(r -> task.equals(r.argument("task_id")))
                .toList();
    }
}

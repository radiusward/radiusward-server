/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.linux;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The shipped {@code deploy/compose} file as an operator would use it: {@code up --wait}, one accounting
 * request through each RADIUS server from the tools container, {@code down -v}. And the documented walk-through, step
 * by step as the README and radiusward.com give it (quickstart, first authentication, failover demo), with the values
 * those pages show: a step that no longer works as written fails here, not for a reader.
 */
@Epic("Operations")
@Feature("Compose stack")
@Link(
        name = "ADR 0015",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0015-container-image.md")
class ComposeSmokeIT {

    private static final String PROJECT = "radiusward-smoke";

    /** The compose directory the walk-through runs in: a copy, since it adds a user to the users file. */
    private static Path composeDir = ContainerCluster.COMPOSE_DIR;

    @TempDir
    Path dir;

    @Test
    void shippedComposeFileAcknowledgesAccounting() throws Exception {
        Result up = compose("up", "-d", "--wait", "--wait-timeout", "120");
        assertThat(up.exit()).as("compose up --wait\n" + up.output()).isZero();
        for (String radiusServer : List.of("server-a:1813", "server-b:1813")) {
            Result acct = compose(
                    "run",
                    "--rm",
                    "tools",
                    "acct",
                    "--server",
                    radiusServer,
                    "--secret",
                    ContainerCluster.SECRET,
                    "--status",
                    "start",
                    "--session-id",
                    "smoke-" + radiusServer.charAt(8));
            assertThat(acct.exit())
                    .as("acct via " + radiusServer + "\n" + acct.output())
                    .isZero();
        }
        Result metrics = compose(
                "run", "--rm", "--entrypoint", "radiusward", "tools", "probe", "http://172.28.0.10:9090/metrics");
        assertThat(metrics.exit()).as("/metrics\n" + metrics.output()).isZero();
        assertThat(metrics.output())
                .contains("radiusward_accounting_events_total")
                .contains("radiusward_jvm_threads");
    }

    @Test
    void theDocumentedWalkThroughWorksAsWritten() throws Exception {
        composeDir = copy(ContainerCluster.COMPOSE_DIR, dir.resolve("compose"));
        Result up = compose("up", "-d", "--wait", "--wait-timeout", "120");
        assertThat(up.exit()).as("compose up --wait\n" + up.output()).isZero();

        // quickstart: a session through server-a, its Start again through server-b
        long start = System.currentTimeMillis() / 1000;
        tools(
                0,
                "acct",
                "--server",
                "server-a:1813",
                "--secret",
                ContainerCluster.SECRET,
                "--status",
                "start",
                "--session-id",
                "s1",
                "--user",
                "alice",
                "--attr",
                "Event-Timestamp=" + start);
        tools(
                0,
                "acct",
                "--server",
                "server-a:1813",
                "--secret",
                ContainerCluster.SECRET,
                "--status",
                "interim",
                "--session-id",
                "s1",
                "--user",
                "alice",
                "--attr",
                "Acct-Session-Time=60",
                "--attr",
                "Acct-Input-Octets=1000");
        tools(
                0,
                "acct",
                "--server",
                "server-a:1813",
                "--secret",
                ContainerCluster.SECRET,
                "--status",
                "stop",
                "--session-id",
                "s1",
                "--user",
                "alice",
                "--attr",
                "Acct-Session-Time=120",
                "--attr",
                "Acct-Input-Octets=2000",
                "--attr",
                "Acct-Terminate-Cause=User-Request");
        tools(
                0,
                "acct",
                "--server",
                "server-b:1813",
                "--secret",
                ContainerCluster.SECRET,
                "--status",
                "start",
                "--session-id",
                "s1",
                "--user",
                "alice",
                "--attr",
                "Event-Timestamp=" + start);
        for (int port : List.of(9090, 9091, 9092)) { // every member computed the same state
            awaitContains(
                    port,
                    "/metrics",
                    "radiusward_accounting_events_total{member=\"" + (port - 9090) + "\",outcome=\"applied\"} 3");
            assertThat(get(port, "/metrics"))
                    .contains("radiusward_accounting_events_total{member=\"" + (port - 9090)
                            + "\",outcome=\"duplicate\"} 1");
        }
        assertThat(get(9090, "/state"))
                .contains("\"applied\":3")
                .contains("\"duplicates\":1")
                .contains("\"stoppedSessions\":1");
        String row = "";
        for (int i = 0; i < 30 && !row.contains("alice"); i++) {
            Result psql = compose(
                    "exec",
                    "-T",
                    "postgres",
                    "psql",
                    "-U",
                    "radiusward",
                    "radius",
                    "-c",
                    "select username, acctsessionid, acctstarttime, acctstoptime, acctsessiontime, acctinputoctets"
                            + " from radacct;");
            row = psql.output();
            Thread.sleep(1_000);
        }
        assertThat(row)
                .as("the session in PostgreSQL")
                .contains("alice")
                .contains("s1")
                .contains("120")
                .contains("2000");

        // first authentication: PAP, CHAP, MS-CHAPv2, a wrong password, a wrong secret
        assertThat(tools(
                        0,
                        "auth",
                        "--server",
                        "server-a:1812",
                        "--secret",
                        ContainerCluster.SECRET,
                        "--user",
                        "alice",
                        "--password",
                        "secret"))
                .as("PAP")
                .contains("Access-Accept");
        for (String method : List.of("chap", "mschapv2")) {
            assertThat(tools(
                            0,
                            "auth",
                            "--server",
                            "server-a:1812",
                            "--secret",
                            ContainerCluster.SECRET,
                            "--user",
                            "alice",
                            "--password",
                            "secret",
                            "--method",
                            method))
                    .as(method)
                    .contains("Access-Accept");
        }
        tools(
                3,
                "auth",
                "--server",
                "server-a:1812",
                "--secret",
                ContainerCluster.SECRET,
                "--user",
                "alice",
                "--password",
                "wrong");
        tools(
                1,
                "auth",
                "--server",
                "server-a:1812",
                "--secret",
                "nope",
                "--user",
                "alice",
                "--password",
                "secret",
                "--timeout",
                "2s",
                "--retries",
                "0");
        assertThat(get(9190, "/metrics"))
                .as("the counts the first-authentication page shows")
                .contains("radiusward_server_access_requests_total{server=\"1\",result=\"received\"} 5")
                .contains(
                        "radiusward_server_access_requests_total{server=\"1\",result=\"message_authenticator_failed\"} 1")
                .contains("radiusward_server_access_requests_total{server=\"1\",result=\"accepted\"} 3")
                .contains("radiusward_server_access_requests_total{server=\"1\",result=\"rejected\"} 1")
                .contains("radiusward_server_access_requests_total{server=\"1\",result=\"responses_sent\"} 4")
                .contains("radiusward_server_access_requests_total{server=\"1\",result=\"rejects_delayed\"} 1");

        // a user added to the users file and a reload with SIGHUP
        Files.writeString(
                composeDir.resolve("config/users"),
                "bob Cleartext-Password := \"bob-pass\"\n",
                java.nio.file.StandardOpenOption.APPEND);
        Process hup = new ProcessBuilder("docker", "kill", "-s", "HUP", PROJECT + "-server-a-1")
                .redirectErrorStream(true)
                .start();
        assertThat(hup.waitFor()).isZero();
        String bob = "";
        for (int i = 0; i < 20 && !bob.contains("Access-Accept"); i++) {
            Thread.sleep(500);
            bob = run(List.of(
                            "run",
                            "--rm",
                            "tools",
                            "auth",
                            "--server",
                            "server-a:1812",
                            "--secret",
                            ContainerCluster.SECRET,
                            "--user",
                            "bob",
                            "--password",
                            "bob-pass"))
                    .output();
        }
        assertThat(bob).as("bob after the reload").contains("Access-Accept");

        // the failover demo: the leader killed under load, nothing lost
        ProcessBuilder demo =
                new ProcessBuilder(composeDir.resolve("demo-failover.sh").toString()).redirectErrorStream(true);
        demo.environment().put("RADIUSWARD_IMAGE", ContainerCluster.IMAGE);
        demo.environment().put("COMPOSE_PROJECT_NAME", PROJECT);
        Process p = demo.start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        System.out.println("demo-failover.sh\n" + out);
        assertThat(p.waitFor()).as("demo-failover.sh\n" + out).isZero();
        assertThat(out.split("lost=0", -1).length - 1)
                .as("nothing lost, in the cluster and in PostgreSQL")
                .isEqualTo(2);
    }

    /** {@code docker compose run --rm tools ...} as the pages alias it ({@code rad}); its output, its exit checked. */
    private static String tools(int exit, String... args) throws Exception {
        List<String> command = new ArrayList<>(List.of("run", "--rm", "tools"));
        command.addAll(List.of(args));
        Result r = run(command);
        assertThat(r.exit()).as(String.join(" ", args) + "\n" + r.output()).isEqualTo(exit);
        return r.output();
    }

    private static Result run(List<String> args) throws Exception {
        return compose(args.toArray(String[]::new));
    }

    private static String get(int port, String path) throws Exception {
        java.net.http.HttpResponse<String> r = java.net.http.HttpClient.newHttpClient()
                .send(
                        java.net.http.HttpRequest.newBuilder(java.net.URI.create("http://localhost:" + port + path))
                                .build(),
                        java.net.http.HttpResponse.BodyHandlers.ofString());
        return r.body();
    }

    private static void awaitContains(int port, String path, String text) throws Exception {
        String body = "";
        for (int i = 0; i < 30 && !body.contains(text); i++) {
            body = get(port, path);
            if (!body.contains(text)) {
                Thread.sleep(500);
            }
        }
        assertThat(body).contains(text);
    }

    /** The compose directory with its scripts, configuration and SQL, copied as a reader's clone has it. */
    private static Path copy(Path source, Path target) throws IOException {
        try (var files = Files.walk(source)) {
            for (Path f : files.toList()) {
                Path to = target.resolve(source.relativize(f).toString());
                if (Files.isDirectory(f)) {
                    Files.createDirectories(to);
                } else {
                    Files.copy(f, to, java.nio.file.StandardCopyOption.COPY_ATTRIBUTES);
                }
            }
        }
        return target;
    }

    @AfterEach
    void down() throws Exception {
        compose("down", "-v", "--remove-orphans");
        composeDir = ContainerCluster.COMPOSE_DIR;
    }

    private record Result(int exit, String output) {}

    private static Result compose(String... args) throws IOException, InterruptedException {
        List<String> command = new ArrayList<>(composeCommand());
        command.addAll(
                List.of("-p", PROJECT, "-f", composeDir.resolve("compose.yaml").toString()));
        command.addAll(List.of(args));
        ProcessBuilder pb = new ProcessBuilder(command).redirectErrorStream(true);
        pb.environment().put("RADIUSWARD_IMAGE", ContainerCluster.IMAGE);
        Process p = pb.start();
        String output = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        if (!p.waitFor(5, TimeUnit.MINUTES)) {
            p.destroyForcibly();
        }
        System.out.println(String.join(" ", command) + "\n" + output);
        return new Result(p.exitValue(), output);
    }

    /** {@code docker compose} (plugin) where available, else the standalone {@code docker-compose}. */
    private static List<String> composeCommand() throws InterruptedException {
        try {
            Process p = new ProcessBuilder("docker", "compose", "version")
                    .redirectErrorStream(true)
                    .start();
            p.getInputStream().readAllBytes();
            if (p.waitFor() == 0) {
                return List.of("docker", "compose");
            }
        } catch (IOException e) {
            // no docker CLI plugin
        }
        return List.of("docker-compose");
    }
}

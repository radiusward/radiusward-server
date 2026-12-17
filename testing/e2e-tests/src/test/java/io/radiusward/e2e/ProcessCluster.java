/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.e2e;

import io.radiusward.testing.Await;
import io.radiusward.testing.LocalCluster;
import io.radiusward.testing.Ports;
import io.radiusward.testing.Reports;
import io.radiusward.tools.admin.AdminClient;
import java.io.File;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Three cluster members and two RADIUS servers as separate {@code java -jar radiusward.jar} processes on loopback,
 * each with its own configuration written to a temp directory and free ports. {@link #kill(String)} is a real
 * {@code kill -9}. Logs stay in the temp directory for failed runs.
 */
final class ProcessCluster implements AutoCloseable {

    static final String SECRET = LocalCluster.SECRET;

    private final Path dir;
    private final Path jar;
    private final int basePort;
    private final Map<String, Integer> managementPorts = new LinkedHashMap<>();
    private final Map<String, Integer> radiusPorts = new LinkedHashMap<>();
    private final Map<String, Process> processes = new LinkedHashMap<>();
    private final Map<String, String> extraServerConfig = new LinkedHashMap<>();
    private String extraNasConfig = "";
    private String extraClusterConfig = "";
    private final Map<String, String> extraNodeConfig = new LinkedHashMap<>();
    private final HttpClient http =
            HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(1)).build();

    ProcessCluster(Path dir) throws IOException {
        this.dir = dir;
        this.jar = Path.of(System.getProperty("radiusward.jar", "../../distribution/target/radiusward.jar"));
        if (!Files.isRegularFile(jar)) {
            throw new IllegalStateException(
                    "radiusward.jar not found at " + jar.toAbsolutePath() + "; build with -Pe2e");
        }
        this.basePort = Ports.freePortBase(3);
        // fixed ports below the ephemeral range: an ephemeral one checked free here can be reused by another
        // process's client socket before the member or RADIUS server binds it
        java.util.Set<Integer> used = new java.util.HashSet<>();
        for (String name : List.of("node-0", "node-1", "node-2", "server-a", "server-b")) {
            managementPorts.put(name, freePort(used));
        }
        radiusPorts.put("server-a", freePort(used));
        radiusPorts.put("server-b", freePort(used));
        writeConfig();
    }

    /** Extra properties for one RADIUS server (e.g. debug settings); call before starting it. */
    ProcessCluster serverConfig(String radiusServer, String properties) throws IOException {
        extraServerConfig.put(radiusServer, properties);
        writeConfig();
        return this;
    }

    /** Extra properties for every member; call before starting them. */
    ProcessCluster clusterConfig(String properties) throws IOException {
        extraClusterConfig = properties;
        writeConfig();
        return this;
    }

    /** Extra properties for one member, used from its next start (e.g. to simulate another release). */
    ProcessCluster nodeConfig(String node, String properties) throws IOException {
        extraNodeConfig.put(node, properties);
        writeConfig();
        return this;
    }

    /** Extra properties for the NAS entry {@code nas.local.*} on every RADIUS server; call before starting them. */
    ProcessCluster nasConfig(String properties) throws IOException {
        extraNasConfig = properties;
        writeConfig();
        return this;
    }

    private void writeConfig() throws IOException {
        Files.writeString(
                dir.resolve("cluster.properties"), """
                profile=small
                cluster.members=localhost,localhost,localhost
                cluster.base.port=%d
                cluster.data.dir=%s
                cluster.leader.heartbeat.timeout=1500ms
                cluster.election.timeout=500ms
                archive.file.sync.level=2
                snapshot.interval=0
                management.http.host=127.0.0.1
                %s
                """.formatted(basePort, dir.resolve("data"), extraClusterConfig));
        for (int i = 0; i < 3; i++) {
            Files.writeString(
                    dir.resolve("node-" + i + ".properties"),
                    "cluster.node.id=" + i + "\nmanagement.http.port=" + managementPorts.get("node-" + i) + "\n"
                            + "cluster.aeron.dir=" + dir.resolve("aeron/node-" + i) + "\n"
                            + extraNodeConfig.getOrDefault("node-" + i, "") + "\n");
        }
        int id = 1;
        for (String g : List.of("server-a", "server-b")) {
            Files.writeString(dir.resolve(g + ".properties"), """
                    profile=small
                    server.id=%d
                    server.listen.host=127.0.0.1
                    server.listen.port=%d
                    server.aeron.dir=%s
                    cluster.members=localhost,localhost,localhost
                    cluster.base.port=%d
                    management.http.host=127.0.0.1
                    management.http.port=%d
                    %s
                    """.formatted(
                            id++,
                            radiusPorts.get(g),
                            dir.resolve("aeron/" + g),
                            basePort,
                            managementPorts.get(g),
                            extraServerConfig.getOrDefault(g, "")));
        }
        Files.writeString(
                dir.resolve("nas-clients.properties"), """
                nas.local.address=127.0.0.1
                nas.local.secret=%s
                nas.local.id=%d
                %s
                """.formatted(SECRET, LocalCluster.NAS_ID, extraNasConfig));
    }

    void startAll() throws Exception {
        Reports.step("start " + String.join(", ", managementPorts.keySet()), () -> {
            for (String name : managementPorts.keySet()) {
                startProcess(name);
            }
            for (String name : managementPorts.keySet()) {
                awaitReady(name);
            }
        });
    }

    /** Names of the processes: node-0..2 and the RADIUS servers. */
    java.util.Set<String> names() {
        return managementPorts.keySet();
    }

    void start(String name) throws IOException {
        Reports.step("start " + name, () -> startProcess(name));
    }

    private void startProcess(String name) throws IOException {
        if (processes.containsKey(name) && processes.get(name).isAlive()) {
            throw new IllegalStateException(name + " already running");
        }
        List<String> command = new ArrayList<>(List.of(
                ProcessHandle.current().info().command().orElse("java"),
                "-Xms256m",
                "-Xmx384m",
                "-XX:+UseG1GC",
                "-jar",
                jar.toAbsolutePath().toString()));
        if (name.startsWith("node-")) {
            command.addAll(List.of(
                    "cluster-node",
                    "--config",
                    dir.resolve("cluster.properties").toString(),
                    "--config",
                    dir.resolve(name + ".properties").toString()));
        } else {
            command.addAll(List.of(
                    "server",
                    "--config",
                    dir.resolve(name + ".properties").toString(),
                    "--config",
                    dir.resolve("nas-clients.properties").toString()));
        }
        File log = dir.resolve(name + ".log").toFile();
        Process process = new ProcessBuilder(command)
                .redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.appendTo(log))
                .start();
        processes.put(name, process);
    }

    /** {@code kill -HUP}: a RADIUS server reloads its configuration files (ADR 0054). */
    void hangUp(String name) throws IOException, InterruptedException {
        Reports.step("SIGHUP " + name, () -> hangUpProcess(name));
    }

    private void hangUpProcess(String name) throws IOException, InterruptedException {
        Process kill = new ProcessBuilder(
                        "kill", "-HUP", Long.toString(processes.get(name).pid()))
                .inheritIO()
                .start();
        if (kill.waitFor() != 0) {
            throw new IllegalStateException("kill -HUP " + name + " failed");
        }
    }

    /** {@code kill -9}. */
    void kill(String name) throws InterruptedException {
        Reports.step("kill -9 " + name, () -> {
            Process p = processes.remove(name);
            p.destroyForcibly();
            p.waitFor();
        });
    }

    /** Graceful stop (SIGTERM). */
    void stop(String name) throws InterruptedException {
        Reports.step("stop " + name, () -> stopProcess(name));
    }

    private void stopProcess(String name) throws InterruptedException {
        Process p = processes.remove(name);
        p.destroy();
        if (!p.waitFor(
                java.util.concurrent.TimeUnit.SECONDS.toMillis(15), java.util.concurrent.TimeUnit.MILLISECONDS)) {
            p.destroyForcibly().waitFor();
        }
    }

    boolean running(String name) {
        return processes.containsKey(name) && processes.get(name).isAlive();
    }

    int radiusPort(String radiusServer) {
        return radiusPorts.get(radiusServer);
    }

    /**
     * Waits until the cluster runs state version {@code version} or later: a fresh cluster activates what all its members
     * run a few seconds after it starts (ADR 0005), and rules of later versions (session identities from 7, TACACS+
     * records from 10) apply only from then.
     */
    void awaitActiveVersion(int version) {
        // from the members' /state over HTTP: an admin client per poll would start a media driver each time
        io.radiusward.testing.Await.until(
                java.time.Duration.ofSeconds(60),
                "state version " + version + " active",
                () -> List.of("node-0", "node-1", "node-2").stream()
                        .filter(this::running)
                        .anyMatch(n -> number(state(n), "stateVersionActive") >= version));
    }

    /** The management port of a member or RADIUS server: {@code /state}, {@code /ready} and its APIs. */
    int managementPort(String name) {
        return managementPorts.get(name);
    }

    String state(String name) {
        try {
            HttpResponse<String> r = http.send(
                    HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + managementPorts.get(name) + "/state"))
                            .timeout(Duration.ofSeconds(2))
                            .build(),
                    HttpResponse.BodyHandlers.ofString());
            return r.body();
        } catch (Exception e) {
            return "";
        }
    }

    /** Body of {@code /ready} (the reason when not ready). */
    String readiness(String name) {
        try {
            return http.send(
                            HttpRequest.newBuilder(
                                            URI.create("http://127.0.0.1:" + managementPorts.get(name) + "/ready"))
                                    .timeout(Duration.ofSeconds(2))
                                    .build(),
                            HttpResponse.BodyHandlers.ofString())
                    .body();
        } catch (Exception e) {
            return "";
        }
    }

    boolean ready(String name) {
        try {
            return http.send(
                                    HttpRequest.newBuilder(URI.create(
                                                    "http://127.0.0.1:" + managementPorts.get(name) + "/ready"))
                                            .timeout(Duration.ofSeconds(2))
                                            .build(),
                                    HttpResponse.BodyHandlers.ofString())
                            .statusCode()
                    == 200;
        } catch (Exception e) {
            return false;
        }
    }

    static String field(String json, String name) {
        Matcher m = Pattern.compile("\"" + name + "\":\"?([^,\"}]*)").matcher(json);
        return m.find() ? m.group(1) : null;
    }

    static long number(String json, String name) {
        String v = field(json, name);
        return v == null ? -1 : Long.parseLong(v);
    }

    void awaitReady(String name) {
        try {
            Await.until(Duration.ofSeconds(60), name + " ready", () -> {
                if (!running(name)) {
                    throw new AssertionError(
                            name + " exited with " + processes.get(name).exitValue());
                }
                return ready(name);
            });
        } catch (AssertionError e) {
            throw new AssertionError(e.getMessage() + "\n" + logTail(name), e); // the temp dir is gone in CI
        }
    }

    /** The last lines of a process log, for failure messages. */
    String logTail(String name) {
        Path log = dir.resolve(name + ".log");
        try {
            List<String> lines = Files.readAllLines(log);
            return "--- last lines of " + log + " ---\n"
                    + String.join("\n", lines.subList(Math.max(0, lines.size() - 60), lines.size()));
        } catch (IOException e) {
            return "(no log " + log + ": " + e + ")";
        }
    }

    String awaitLeader() {
        return Reports.step("leader elected", this::awaitLeaderQuietly);
    }

    private String awaitLeaderQuietly() {
        String[] leader = new String[1];
        try {
            Await.until(Duration.ofSeconds(60), "leader", () -> {
                for (String n : List.of("node-0", "node-1", "node-2")) {
                    if (running(n) && "LEADER".equals(field(state(n), "role"))) {
                        leader[0] = n;
                        return true;
                    }
                }
                return false;
            });
        } catch (AssertionError e) {
            throw new AssertionError(
                    e.getMessage() + "\n" + logTail("node-0") + "\n" + logTail("node-1") + "\n" + logTail("node-2"), e);
        }
        return leader[0];
    }

    /** Waits until all running members report the same applied count and digest. */
    void awaitConverged() {
        Reports.step("replicas converged", this::awaitConvergedQuietly);
    }

    private void awaitConvergedQuietly() {
        Await.until(Duration.ofSeconds(60), "replicas converged", () -> {
            String digest = null;
            long applied = -1;
            for (String n : List.of("node-0", "node-1", "node-2")) {
                if (!running(n)) {
                    continue;
                }
                String s = state(n);
                if (digest == null) {
                    digest = field(s, "stateDigest");
                    applied = number(s, "applied");
                } else if (!digest.equals(field(s, "stateDigest")) || applied != number(s, "applied")) {
                    return false;
                }
            }
            return digest != null && applied >= 0;
        });
    }

    AdminClient admin() {
        return new AdminClient(List.of("localhost", "localhost", "localhost"), basePort);
    }

    Path clusterDir(String node) {
        return dir.resolve("data").resolve(node).resolve("cluster");
    }

    Path jar() {
        return jar;
    }

    Path dir() {
        return dir;
    }

    private static int freePort(java.util.Set<Integer> used) {
        while (true) {
            int port = Ports.freePort();
            if (used.add(port)) {
                return port;
            }
        }
    }

    @Override
    public void close() {
        for (Process p : processes.values()) {
            p.destroyForcibly();
        }
        for (Process p : processes.values()) {
            try {
                p.waitFor();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        processes.clear();
    }
}

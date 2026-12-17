/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.linux;

import com.github.dockerjava.api.DockerClient;
import com.github.dockerjava.api.command.InspectContainerResponse;
import com.github.dockerjava.api.model.Capability;
import com.github.dockerjava.api.model.Device;
import io.radiusward.testing.Reports;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.testcontainers.DockerClientFactory;
import org.testcontainers.containers.Container.ExecResult;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.Network;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.images.builder.Transferable;
import org.testcontainers.utility.DockerImageName;
import org.testcontainers.utility.MountableFile;

/**
 * Three cluster members, two RADIUS servers and a tools container in one Docker network with the static addresses
 * and configuration files of {@code deploy/compose}, so the shipped configuration is what gets tested.
 *
 * <p>Everything that talks to the containers runs inside the network, from the tools container: on macOS the
 * host cannot reach container addresses, and published UDP ports rewrite the NAS source address.
 *
 * <p>Members use the test image (LazyFS, iptables, root); RADIUS servers and tools the release image.
 */
final class ContainerCluster implements AutoCloseable {

    static final String IMAGE = System.getProperty("radiusward.image", "radiusward:dev");
    static final String TEST_IMAGE = System.getProperty("radiusward.test.image", "radiusward-test:dev");
    /** systemd as PID 1 with the units of deploy/systemd (testing/linux-tests/docker/Dockerfile.systemd). */
    static final String SYSTEMD_IMAGE = System.getProperty("radiusward.systemd.image", "radiusward-systemd:dev");

    static final Path COMPOSE_DIR = Path.of(System.getProperty("radiusward.compose.dir", "../../deploy/compose"));
    static final String SECRET = "testing123";
    static final int NAS_ID = 1001;
    static final String MEMBERS = "172.28.0.10,172.28.0.11,172.28.0.12";
    static final String SERVERS = "172.28.0.20:1813,172.28.0.21:1813";
    static final String TOOLS_IP = "172.28.0.30";
    static final String TACACS_KEY = "linux-tests-tacacs";
    /**
     * Where a RADIUS server finds the key that seals catch-all secrets in the configuration database, copied in when
     * its environment names it ({@code RADIUSWARD_CONFIG_SECRETS_KEY_FILE}, ConfigDatabaseOutageIT): 32 bytes, base64.
     */
    static final String CONFIG_SECRETS_KEY = "bGludXgtdGVzdHMtY29uZmlnLXNlY3JldC1rZXktMzI=";

    private static final long MIB = 1024L * 1024;
    private static final Pattern ROLE = Pattern.compile("\"role\":\"(\\w+)\"");
    private static final Pattern NUMBER_FIELD = Pattern.compile("\"(\\w+)\":(-?\\d+)");
    private static final Pattern STRING_FIELD = Pattern.compile("\"(\\w+)\":\"([^\"]*)\"");

    /** What differs between tests. */
    record Options(
            int fileSyncLevel,
            boolean lazyFs,
            long nodeMemoryMib,
            long serverMemoryMib,
            long dataTmpfsMib,
            boolean postgres,
            Map<String, String> nodeEnv,
            Map<String, String> serverEnv,
            boolean systemd,
            boolean kafka,
            String release) {
        static Options defaults() {
            return new Options(2, false, 1024, 384, 0, false, Map.of(), Map.of(), false, false, null);
        }

        /**
         * Members and RADIUS servers on a released image ({@code ghcr.io/radiusward/radiusward-server:X.Y.Z}), each
         * member's data on a named volume, to be replaced one by one with the build under test ({@link #upgrade}).
         */
        Options release(String image) {
            return new Options(
                    fileSyncLevel,
                    lazyFs,
                    nodeMemoryMib,
                    serverMemoryMib,
                    dataTmpfsMib,
                    postgres,
                    nodeEnv,
                    serverEnv,
                    systemd,
                    kafka,
                    image);
        }

        /**
         * Members and RADIUS servers in the systemd test image, started by the shipped units of {@code deploy/systemd}
         * ({@link #SYSTEMD_IMAGE}, SystemdFailoverIT).
         */
        Options systemd(boolean on) {
            return new Options(
                    fileSyncLevel,
                    lazyFs,
                    nodeMemoryMib,
                    serverMemoryMib,
                    dataTmpfsMib,
                    postgres,
                    nodeEnv,
                    serverEnv,
                    on,
                    kafka,
                    release);
        }

        Options fileSyncLevel(int level) {
            return new Options(
                    level,
                    lazyFs,
                    nodeMemoryMib,
                    serverMemoryMib,
                    dataTmpfsMib,
                    postgres,
                    nodeEnv,
                    serverEnv,
                    systemd,
                    kafka,
                    release);
        }

        Options lazyFs(boolean on) {
            return new Options(
                    fileSyncLevel,
                    on,
                    nodeMemoryMib,
                    serverMemoryMib,
                    dataTmpfsMib,
                    postgres,
                    nodeEnv,
                    serverEnv,
                    systemd,
                    kafka,
                    release);
        }

        /** Data directory on a tmpfs of this size (0: the image volume), to run out of disk space. */
        Options dataTmpfsMib(long mib) {
            return new Options(
                    fileSyncLevel,
                    lazyFs,
                    nodeMemoryMib,
                    serverMemoryMib,
                    mib,
                    postgres,
                    nodeEnv,
                    serverEnv,
                    systemd,
                    kafka,
                    release);
        }

        Options memoryMib(long node, long radiusServer) {
            return new Options(
                    fileSyncLevel,
                    lazyFs,
                    node,
                    radiusServer,
                    dataTmpfsMib,
                    postgres,
                    nodeEnv,
                    serverEnv,
                    systemd,
                    kafka,
                    release);
        }

        /** PostgreSQL at the compose address with the compose sink {@code pg} enabled on the members. */
        Options postgres(boolean on) {
            return new Options(
                    fileSyncLevel,
                    lazyFs,
                    nodeMemoryMib,
                    serverMemoryMib,
                    dataTmpfsMib,
                    on,
                    nodeEnv,
                    serverEnv,
                    systemd,
                    kafka,
                    release);
        }

        /**
         * A single-node Kafka at {@link #KAFKA_IP} and the Kafka sink {@code kafka} on the members: the release's plug-in
         * zip (unpacked by the build) as their plug-in directory, {@code deploy/compose/config/kafka-sink.properties}.
         */
        Options kafka(boolean on) {
            return new Options(
                    fileSyncLevel,
                    lazyFs,
                    nodeMemoryMib,
                    serverMemoryMib,
                    dataTmpfsMib,
                    postgres,
                    nodeEnv,
                    serverEnv,
                    systemd,
                    on,
                    release);
        }

        /** An extra environment variable for every RADIUS server, e.g. {@code RADIUSWARD_TACACS_ENABLED=true}. */
        Options serverEnv(String name, String value) {
            Map<String, String> env = new LinkedHashMap<>(serverEnv);
            env.put(name, value);
            return new Options(
                    fileSyncLevel,
                    lazyFs,
                    nodeMemoryMib,
                    serverMemoryMib,
                    dataTmpfsMib,
                    postgres,
                    nodeEnv,
                    Map.copyOf(env),
                    systemd,
                    kafka,
                    release);
        }

        /**
         * Plain TACACS+ on port 49 of every RADIUS server (ADR 0070), the compose NAS entry, which covers the tools
         * container, allowed with the key {@link #TACACS_KEY}.
         */
        Options tacacs() {
            return serverEnv("RADIUSWARD_TACACS_ENABLED", "true")
                    .serverEnv("RADIUSWARD_TACACS_PLAIN_PORT", "49")
                    .serverEnv("RADIUSWARD_NAS_COMPOSE_TACACS_KEY", TACACS_KEY);
        }

        /** An extra environment variable for every member, e.g. {@code RADIUSWARD_SINK_PG_MAX_LAG=30s}. */
        Options env(String name, String value) {
            Map<String, String> env = new LinkedHashMap<>(nodeEnv);
            env.put(name, value);
            return new Options(
                    fileSyncLevel,
                    lazyFs,
                    nodeMemoryMib,
                    serverMemoryMib,
                    dataTmpfsMib,
                    postgres,
                    Map.copyOf(env),
                    serverEnv,
                    systemd,
                    kafka,
                    release);
        }
    }

    /** A member or RADIUS server as seen from inside the network. */
    record Member(String name, String ip, GenericContainer<?> container) {}

    private final String testName;
    private final Options options;
    private final DockerClient docker = DockerClientFactory.instance().client();
    private final Network network;
    private final List<Member> nodes = new ArrayList<>();
    private final List<Member> radiusServers = new ArrayList<>();
    private final GenericContainer<?> tools;
    private final GenericContainer<?> postgres;
    private final GenericContainer<?> kafka;
    /** Each member's data volume, by member id, with {@link Options#release}: it outlives the member's container. */
    private final Map<Integer, String> volumes = new java.util.HashMap<>();

    static final String KAFKA_IP = "172.28.0.60";
    static final Path KAFKA_PLUGIN = Path.of(System.getProperty("radiusward.kafka.plugin", "target/kafka-plugin"));
    static final String POSTGRES_IP = "172.28.0.40";
    static final String JDBC_URL = "jdbc:postgresql://" + POSTGRES_IP + ":5432/radius";

    /** Where clusters closed during the current test saved their logs, for {@link FailureLogs}. */
    static final List<Path> savedLogs = new java.util.concurrent.CopyOnWriteArrayList<>();

    ContainerCluster(String testName, Options options) {
        this.testName = testName;
        this.options = options;
        network = Network.builder()
                .createNetworkCmdModifier(cmd -> cmd.withIpam(new com.github.dockerjava.api.model.Network.Ipam()
                        .withConfig(
                                new com.github.dockerjava.api.model.Network.Ipam.Config().withSubnet("172.28.0.0/24"))))
                .build();
        tools = new GenericContainer<>(DockerImageName.parse(IMAGE))
                .withNetwork(network)
                .withCreateContainerCmdModifier(cmd ->
                        cmd.withIpv4Address(TOOLS_IP).withHostName("tools").withEntrypoint("sleep", "infinity"));
        if (options.kafka()) {
            // verify-export --config reads the sink from a members' file: the compose one, naming only this sink
            tools.withCopyToContainer(MountableFile.forHostPath(KAFKA_PLUGIN), "/opt/radiusward/plugins")
                    .withCopyToContainer(
                            Transferable.of("export.sinks=kafka\n"
                                    + new String(config("kafka-sink.properties").getBytes(), StandardCharsets.UTF_8)
                                            .replaceAll("(?m)^export\\.sinks=.*$", "")),
                            "/etc/radiusward/verify-kafka.properties");
        }
        kafka = options.kafka()
                ? new GenericContainer<>(DockerImageName.parse("apache/kafka:4.4.0"))
                        .withNetwork(network)
                        .withEnv("KAFKA_NODE_ID", "1")
                        .withEnv("KAFKA_PROCESS_ROLES", "broker,controller")
                        .withEnv("KAFKA_LISTENERS", "PLAINTEXT://:9092,CONTROLLER://:9093")
                        .withEnv("KAFKA_ADVERTISED_LISTENERS", "PLAINTEXT://" + KAFKA_IP + ":9092")
                        .withEnv("KAFKA_CONTROLLER_LISTENER_NAMES", "CONTROLLER")
                        .withEnv("KAFKA_LISTENER_SECURITY_PROTOCOL_MAP", "CONTROLLER:PLAINTEXT,PLAINTEXT:PLAINTEXT")
                        .withEnv("KAFKA_CONTROLLER_QUORUM_VOTERS", "1@localhost:9093")
                        .withEnv("KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR", "1")
                        .withEnv("KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR", "1")
                        .withEnv("KAFKA_TRANSACTION_STATE_LOG_MIN_ISR", "1")
                        .withEnv("KAFKA_HEAP_OPTS", "-Xms256m -Xmx512m")
                        .waitingFor(Wait.forLogMessage(".*Kafka Server started.*", 1)
                                .withStartupTimeout(Duration.ofMinutes(2)))
                        .withCreateContainerCmdModifier(
                                cmd -> cmd.withIpv4Address(KAFKA_IP).withHostName("kafka"))
                : null;
        postgres = options.postgres()
                ? new GenericContainer<>(DockerImageName.parse("postgres:17-alpine"))
                        .withNetwork(network)
                        .withEnv("POSTGRES_DB", "radius")
                        .withEnv("POSTGRES_USER", "radiusward")
                        .withEnv("POSTGRES_PASSWORD", "radiusward")
                        .withCreateContainerCmdModifier(
                                cmd -> cmd.withIpv4Address(POSTGRES_IP).withHostName("postgres"))
                : null;
        for (int i = 0; i < 3; i++) {
            nodes.add(new Member("node-" + i, "172.28.0.1" + i, node(i)));
        }
        for (int i = 0; i < 2; i++) {
            radiusServers.add(new Member("server-" + (char) ('a' + i), "172.28.0.2" + i, radiusServer(i)));
        }
    }

    private GenericContainer<?> node(int id) {
        if (options.systemd()) {
            return systemdNode(id);
        }
        return node(id, options.release() != null ? options.release() : TEST_IMAGE);
    }

    /** A member on {@code image}: the test image (LazyFS), or a plain release image and its data volume. */
    private GenericContainer<?> node(int id, String image) {
        String ip = "172.28.0.1" + id;
        String volume = options.release() == null
                ? null
                : volumes.computeIfAbsent(
                        id,
                        k -> docker.createVolumeCmd()
                                .withName("radiusward-" + testName + "-node-" + k + "-" + System.nanoTime())
                                .exec()
                                .getName());
        GenericContainer<?> c = new GenericContainer<>(DockerImageName.parse(image))
                .withNetwork(network)
                .withEnv("RADIUSWARD_PROFILE", "small")
                .withEnv("RADIUSWARD_CLUSTER_NODE_ID", Integer.toString(id))
                .withEnv("RADIUSWARD_ARCHIVE_FILE_SYNC_LEVEL", Integer.toString(options.fileSyncLevel()))
                .withEnv("RADIUSWARD_TEST_LAZYFS", options.lazyFs() ? "1" : "0")
                // the compose configuration exports to its PostgreSQL; tests that want an exporter set it themselves
                .withEnv("RADIUSWARD_EXPORT_SINKS", exportSinks())
                .withEnv(options.nodeEnv())
                // a small tmpfs data directory needs a matching warning threshold (default 1 GiB)
                .withEnv(
                        "RADIUSWARD_CLUSTER_DISK_MIN_FREE",
                        options.dataTmpfsMib() > 0 ? options.dataTmpfsMib() / 4 + "m" : "1g")
                .withCopyToContainer(config("cluster.properties"), "/etc/radiusward/cluster.properties")
                .withCommand("cluster-node", "--config", "/etc/radiusward/cluster.properties")
                .withCreateContainerCmdModifier(cmd -> {
                    cmd.withIpv4Address(ip).withHostName("node-" + id);
                    cmd.getHostConfig()
                            .withShmSize(512 * MIB)
                            .withMemory(options.nodeMemoryMib() * MIB)
                            .withMemorySwap(options.nodeMemoryMib() * MIB)
                            .withNanoCPUs(1_000_000_000L)
                            .withCapAdd(Capability.NET_ADMIN);
                    if (options.lazyFs()) {
                        cmd.getHostConfig()
                                .withPrivileged(true)
                                .withDevices(new Device("rwm", "/dev/fuse", "/dev/fuse"));
                    }
                    if (options.dataTmpfsMib() > 0) {
                        cmd.getHostConfig()
                                .withTmpFs(Map.of("/var/lib/radiusward", "rw,size=" + options.dataTmpfsMib() + "m"));
                    }
                    if (volume != null) {
                        cmd.getHostConfig()
                                .withBinds(new com.github.dockerjava.api.model.Bind(
                                        volume, new com.github.dockerjava.api.model.Volume("/var/lib/radiusward")));
                    }
                });
        if (options.kafka()) {
            withKafkaSink(c);
        }
        return c;
    }

    /** The members' export.sinks: the compose PostgreSQL and/or the Kafka sink, as the options ask. */
    private String exportSinks() {
        List<String> sinks = new ArrayList<>();
        if (options.postgres()) {
            sinks.add("pg");
        }
        if (options.kafka()) {
            sinks.add("kafka");
        }
        return String.join(",", sinks);
    }

    /** The Kafka sink on a member: the plug-in and its settings, as compose.kafka.yaml gives them. */
    private void withKafkaSink(GenericContainer<?> c) {
        c.withCopyToContainer(MountableFile.forHostPath(KAFKA_PLUGIN), "/opt/radiusward/plugins")
                .withCopyToContainer(config("kafka-sink.properties"), "/etc/radiusward/kafka-sink.properties")
                .withCommand(
                        "cluster-node",
                        "--config",
                        "/etc/radiusward/cluster.properties",
                        "--config",
                        "/etc/radiusward/kafka-sink.properties");
    }

    private GenericContainer<?> radiusServer(int index) {
        if (options.systemd()) {
            return systemdServer(index);
        }
        return radiusServer(index, options.release() != null ? options.release() : IMAGE);
    }

    private GenericContainer<?> radiusServer(int index, String image) {
        String ip = "172.28.0.2" + index;
        return new GenericContainer<>(DockerImageName.parse(image))
                .withNetwork(network)
                .withEnv("RADIUSWARD_PROFILE", "small")
                .withEnv("RADIUSWARD_SERVER_ID", Integer.toString(index + 1))
                .withEnv("RADIUSWARD_SERVER_EGRESS_HOST", ip)
                .withEnv("NAS_SECRET", SECRET)
                .withEnv(options.serverEnv())
                .withCopyToContainer(config("server.properties"), "/etc/radiusward/server.properties")
                .withCopyToContainer(config("nas-clients.properties"), "/etc/radiusward/nas-clients.properties")
                // server.properties enables authentication with the demo users file, as compose mounts it
                .withCopyToContainer(config("users"), "/etc/radiusward/users")
                .withCopyToContainer(
                        Transferable.of(CONFIG_SECRETS_KEY),
                        options.serverEnv().getOrDefault("RADIUSWARD_CONFIG_SECRETS_KEY_FILE", "/tmp/unused.key"))
                .withCommand(
                        "server",
                        "--config",
                        "/etc/radiusward/server.properties",
                        "--config",
                        "/etc/radiusward/nas-clients.properties")
                .withCreateContainerCmdModifier(cmd -> {
                    cmd.withIpv4Address(ip).withHostName("server-" + (char) ('a' + index));
                    if (options.serverEnv().containsKey("RADIUSWARD_TACACS_ENABLED")) {
                        // TACACS+ on port 49 as the image's unprivileged user: explicit here, Docker's default since
                        // 20.10; how deployments open ports 49 and 300 is the plan's T10
                        cmd.getHostConfig().withSysctls(Map.of("net.ipv4.ip_unprivileged_port_start", "0"));
                    }
                    cmd.getHostConfig()
                            .withShmSize(128 * MIB)
                            .withMemory(options.serverMemoryMib() * MIB)
                            .withMemorySwap(options.serverMemoryMib() * MIB)
                            .withNanoCPUs(1_000_000_000L);
                });
    }

    // ---- systemd (Options.systemd): the shipped units start radiusward, as docs/operations/bare-metal.md describes
    // ----

    static final String NODE_UNIT = "radiusward-node";
    static final String SERVER_UNIT = "radiusward-server";

    private GenericContainer<?> systemdNode(int id) {
        StringBuilder env = new StringBuilder()
                .append("RADIUSWARD_PROFILE=small\n")
                .append("RADIUSWARD_CLUSTER_NODE_ID=")
                .append(id)
                .append('\n')
                .append("RADIUSWARD_ARCHIVE_FILE_SYNC_LEVEL=")
                .append(options.fileSyncLevel())
                .append('\n')
                .append("RADIUSWARD_EXPORT_SINKS=\n");
        options.nodeEnv().forEach((k, v) -> env.append(k).append('=').append(v).append('\n'));
        return systemdContainer("172.28.0.1" + id, "node-" + id, options.nodeMemoryMib(), 512)
                .withCopyToContainer(config("cluster.properties"), "/etc/radiusward/cluster.properties")
                .withCopyToContainer(Transferable.of(env.toString()), "/etc/radiusward/radiusward.env");
    }

    private GenericContainer<?> systemdServer(int index) {
        String ip = "172.28.0.2" + index;
        StringBuilder env = new StringBuilder("RADIUSWARD_PROFILE=small\n"
                + "RADIUSWARD_SERVER_ID=" + (index + 1) + "\n"
                + "RADIUSWARD_SERVER_EGRESS_HOST=" + ip + "\n"
                + "NAS_SECRET=" + SECRET + "\n");
        options.serverEnv()
                .forEach((k, v) -> env.append(k).append('=').append(v).append('\n'));
        GenericContainer<?> c = systemdContainer(ip, "server-" + (char) ('a' + index), options.serverMemoryMib(), 128);
        if (options.serverEnv().containsKey("RADIUSWARD_TACACS_ENABLED")) {
            // Linux's own limit, not Docker's default 0: only the unit's drop-in (CAP_NET_BIND_SERVICE) can open port
            // 49
            c.withCreateContainerCmdModifier(
                    cmd -> cmd.getHostConfig().withSysctls(Map.of("net.ipv4.ip_unprivileged_port_start", "1024")));
        }
        return c.withCopyToContainer(config("server.properties"), "/etc/radiusward/server.properties")
                .withCopyToContainer(config("nas-clients.properties"), "/etc/radiusward/nas-clients.properties")
                .withCopyToContainer(config("users"), "/etc/radiusward/users")
                .withCopyToContainer(Transferable.of(env.toString()), "/etc/radiusward/radiusward.env");
    }

    /** systemd as PID 1 needs a privileged container and tmpfs on /run; it gets a little memory of its own. */
    private GenericContainer<?> systemdContainer(String ip, String host, long memoryMib, long shmMib) {
        return new GenericContainer<>(DockerImageName.parse(SYSTEMD_IMAGE))
                .withNetwork(network)
                .withCreateContainerCmdModifier(cmd -> {
                    cmd.withIpv4Address(ip).withHostName(host);
                    cmd.getHostConfig()
                            .withPrivileged(true)
                            .withTmpFs(Map.of("/run", "rw", "/run/lock", "rw"))
                            .withShmSize(shmMib * MIB)
                            .withMemory((memoryMib + 128) * MIB)
                            .withMemorySwap((memoryMib + 128) * MIB)
                            .withNanoCPUs(1_000_000_000L);
                });
    }

    /** The unit that runs radiusward in a member's or RADIUS server's container. */
    static String unit(Member m) {
        return m.name().startsWith("node-") ? NODE_UNIT : SERVER_UNIT;
    }

    /** {@code systemctl <args>} in the container of {@code m}. */
    ExecResult systemctl(Member m, String... args) {
        String[] command = new String[args.length + 1];
        command[0] = "systemctl";
        System.arraycopy(args, 0, command, 1, args.length);
        return exec(m.container(), command);
    }

    /** {@code systemctl is-active} of the member's or RADIUS server's unit: active, activating, deactivating, inactive… */
    String unitState(Member m) {
        return systemctl(m, "is-active", unit(m)).getStdout().trim();
    }

    /** How often systemd restarted the unit ({@code Restart=on-failure}). */
    long unitRestarts(Member m) {
        String out = systemctl(m, "show", "-p", "NRestarts", "--value", unit(m))
                .getStdout()
                .trim();
        return out.isEmpty() ? 0 : Long.parseLong(out);
    }

    /** Waits until systemd has booted, then enables and starts the unit, as an operator would. */
    private void enableUnit(Member m) {
        long deadline = System.nanoTime() + Duration.ofSeconds(60).toNanos();
        while (!systemctl(m, "is-system-running").getStdout().trim().matches("running|degraded")) {
            if (System.nanoTime() > deadline) {
                throw new IllegalStateException(m.name() + ": systemd did not finish booting");
            }
            sleep(250);
        }
        execOrFail(m.container(), "systemctl", "enable", "--now", unit(m));
    }

    private static Transferable config(String file) {
        try {
            return Transferable.of(
                    Files.readAllBytes(COMPOSE_DIR.resolve("config").resolve(file)));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Starts everything and waits until all members and RADIUS servers report ready; cleans up if that fails. */
    ContainerCluster start() {
        return Reports.step(
                "start " + nodes.size() + " members and " + radiusServers.size() + " RADIUS servers", this::startAll);
    }

    private ContainerCluster startAll() {
        try {
            tools.start();
            if (postgres != null) {
                postgres.start();
                awaitPostgres(Duration.ofSeconds(60));
            }
            if (kafka != null) {
                kafka.start();
            }
            nodes.parallelStream().forEach(n -> n.container().start());
            if (options.systemd()) {
                nodes.parallelStream().forEach(this::enableUnit);
            }
            awaitReady(nodes, Duration.ofSeconds(60));
            radiusServers.parallelStream().forEach(g -> g.container().start());
            if (options.systemd()) {
                radiusServers.parallelStream().forEach(this::enableUnit);
            }
            awaitReady(radiusServers, Duration.ofSeconds(60));
            return this;
        } catch (RuntimeException e) {
            close();
            throw e;
        }
    }

    // ---- PostgreSQL (Options.postgres) -----------------------------------------------------------

    /** Stops the database container (connections refused) without removing it. */
    void stopPostgres() {
        Reports.step("stop PostgreSQL", () -> {
            docker.stopContainerCmd(postgres.getContainerId()).withTimeout(5).exec();
        });
    }

    void startPostgres() {
        Reports.step("start PostgreSQL", () -> {
            docker.startContainerCmd(postgres.getContainerId()).exec();
            awaitPostgres(Duration.ofSeconds(60));
        });
    }

    private void awaitPostgres(Duration timeout) {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (exec(postgres, "pg_isready", "-U", "radiusward", "-d", "radius").getExitCode() != 0) {
            if (System.nanoTime() > deadline) {
                throw new IllegalStateException("PostgreSQL not ready after " + timeout);
            }
            sleep(250);
        }
    }

    /** One value from {@code psql -tA}. */
    String psql(String sql) {
        ExecResult r = exec(postgres, "psql", "-U", "radiusward", "-d", "radius", "-tAc", sql);
        if (r.getExitCode() != 0) {
            throw new IllegalStateException(sql + ": " + r.getStderr());
        }
        return r.getStdout().trim();
    }

    /** A sink row of {@code radiusward admin sinks}. */
    record SinkRow(String name, long checkpoint, long lagBytes, int owner, long epoch, boolean detached) {}

    Map<String, SinkRow> sinks() {
        ExecResult r = radiusward("admin", "sinks", "--members", MEMBERS, "--egress-host", TOOLS_IP);
        Map<String, SinkRow> rows = new LinkedHashMap<>();
        for (String line : r.getStdout().split("\n")) {
            String[] f = line.trim().split("\\s+");
            if (f.length >= 8 && !f[0].equals("sink") && f[1].matches("\\d+")) {
                rows.put(
                        f[0],
                        new SinkRow(
                                f[0],
                                Long.parseLong(f[1]),
                                Long.parseLong(f[2]),
                                Integer.parseInt(f[3]),
                                Long.parseLong(f[4]),
                                Boolean.parseBoolean(f[6])));
            }
        }
        return rows;
    }

    /** Waits until sink {@code name} has written everything ({@code lag_bytes} 0). */
    void awaitExportCaughtUp(String name, Duration timeout) {
        awaitExportLagBelow(name, 1, timeout);
    }

    /** Waits until sink {@code name} is less than {@code bytes} behind (under continuous load it is rarely 0). */
    void awaitExportLagBelow(String name, long bytes, Duration timeout) {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            SinkRow row = sinks().get(name);
            if (row != null && row.lagBytes() < bytes) {
                return;
            }
            sleep(1_000);
        }
        throw new IllegalStateException("sink " + name + " did not catch up: " + sinks());
    }

    /** {@code radiusward admin verify-export} against the database and the cluster. */
    ExecResult verifyExport(String ackLog) {
        ExecResult r = radiusward(
                "admin",
                "verify-export",
                "--jdbc-url",
                JDBC_URL,
                "--jdbc-user",
                "radiusward",
                "--jdbc-password",
                "radiusward",
                "--ack-log",
                ackLog,
                "--nas-id",
                Integer.toString(NAS_ID),
                "--members",
                MEMBERS,
                "--egress-host",
                TOOLS_IP);
        System.out.println(r.getStdout() + r.getStderr());
        return r;
    }

    /** {@code radiusward admin verify-export} against the Kafka sink (read back through its plug-in) and the cluster. */
    ExecResult verifyKafkaExport(String ackLog) {
        ExecResult r = radiusward(
                "admin",
                "verify-export",
                "--config",
                "/etc/radiusward/verify-kafka.properties",
                "--sink",
                "kafka",
                "--ack-log",
                ackLog,
                "--nas-id",
                Integer.toString(NAS_ID),
                "--members",
                MEMBERS,
                "--egress-host",
                TOOLS_IP);
        System.out.println(r.getStdout() + r.getStderr());
        return r;
    }

    /** What {@code radclient tacacs load} reports: records sent, acknowledged, never acknowledged, attempts. */
    record TacacsLoadResult(long records, long acknowledged, long failed, long attempts) {
        static TacacsLoadResult parse(String out) {
            Matcher m = Pattern.compile("records=(\\d+) acknowledged=(\\d+) failed=(\\d+) attempts=(\\d+)")
                    .matcher(out);
            if (!m.find()) {
                throw new IllegalStateException("no TACACS+ load summary in: " + out);
            }
            return new TacacsLoadResult(
                    Long.parseLong(m.group(1)),
                    Long.parseLong(m.group(2)),
                    Long.parseLong(m.group(3)),
                    Long.parseLong(m.group(4)));
        }
    }

    /**
     * {@code radclient tacacs load} from the tools container to RADIUS server {@code server} (plain TACACS+, {@link
     * Options#tacacs()}): {@code tasks} tasks of a START, two WATCHDOGs and a STOP at {@code rate} records per second.
     * The same {@code prefix} and {@code startTime} send the same records again.
     */
    TacacsLoadResult tacacsLoad(Member server, int tasks, int rate, String prefix, long startTime, String ackLog) {
        return Reports.step("TACACS+ load: " + tasks + " tasks to " + server.name() + " at " + rate + "/s", () -> {
            ExecResult r = radiusward(
                    "radclient",
                    "tacacs",
                    "load",
                    "--server",
                    server.ip() + ":49",
                    "--key",
                    TACACS_KEY,
                    "--tasks",
                    Integer.toString(tasks),
                    "--watchdogs",
                    "2",
                    "--connections",
                    "4",
                    "--rate",
                    Integer.toString(rate),
                    "--timeout",
                    "15s",
                    "--retries",
                    "8",
                    "--task-prefix",
                    prefix,
                    "--start-time",
                    Long.toString(startTime),
                    "--ack-log",
                    ackLog);
            System.out.println(r.getStdout() + r.getStderr());
            Reports.attach("radclient tacacs load " + prefix, r.getStdout());
            return TacacsLoadResult.parse(r.getStdout());
        });
    }

    /** {@code radiusward admin verify-export --tacacs-ack-log} against the PostgreSQL sink's {@code tacacs_accounting}. */
    ExecResult verifyTacacsExport(String ackLog) {
        ExecResult r = radiusward(
                "admin",
                "verify-export",
                "--jdbc-url",
                JDBC_URL,
                "--jdbc-user",
                "radiusward",
                "--jdbc-password",
                "radiusward",
                "--tacacs-ack-log",
                ackLog,
                "--nas-id",
                Integer.toString(NAS_ID));
        System.out.println(r.getStdout() + r.getStderr());
        return r;
    }

    /** {@code /metrics} of a member or RADIUS server. */
    String metrics(Member m) {
        return radiusward("probe", "http://" + m.ip() + ":9090/metrics").getStdout();
    }

    /**
     * {@code /metrics} of a member read from inside its container with bash, no JVM started: fast enough (tens of
     * milliseconds) to time what happens within seconds; empty if the member does not answer.
     */
    String quickMetrics(Member m) {
        ExecResult r = exec(
                m.container(),
                "bash",
                "-c",
                "exec 3<>/dev/tcp/127.0.0.1/9090 && printf 'GET /metrics HTTP/1.0\\r\\n\\r\\n' >&3 && cat <&3");
        return r.getExitCode() == 0 ? r.getStdout() : "";
    }

    /**
     * An HTTP request to {@code m}'s management port, sent from inside its container with bash (no JVM started):
     * the response's status line, headers and body; empty if nothing answers.
     *
     * @param headers extra header lines, e.g. {@code Authorization: Bearer ...}
     * @param body the JSON body, {@code null} for none
     */
    String http(Member m, String method, String path, List<String> headers, String body) {
        StringBuilder request = new StringBuilder(method + " " + path + " HTTP/1.0\r\n");
        headers.forEach(h -> request.append(h).append("\r\n"));
        byte[] bytes = body == null ? new byte[0] : body.getBytes(StandardCharsets.UTF_8);
        if (body != null) {
            request.append("Content-Type: application/json\r\n");
        }
        request.append("Content-Length: ").append(bytes.length).append("\r\n\r\n");
        if (body != null) {
            request.append(body);
        }
        String encoded = java.util.Base64.getEncoder() // no quoting of the JSON for bash
                .encodeToString(request.toString().getBytes(StandardCharsets.UTF_8));
        ExecResult r = exec(
                m.container(),
                "bash",
                "-c",
                "exec 3<>/dev/tcp/127.0.0.1/9090 && echo " + encoded + " | base64 -d >&3 && cat <&3");
        return r.getExitCode() == 0 ? r.getStdout() : "";
    }

    /** Sum of one metric family's samples in a {@code /metrics} text. */
    static double metric(String metrics, String family) {
        double sum = 0;
        for (String line : metrics.split("\n")) {
            if (line.startsWith(family + "{") || line.startsWith(family + " ")) {
                String v = line.substring(line.lastIndexOf(' ') + 1);
                if (!v.equals("NaN")) {
                    sum += Double.parseDouble(v);
                }
            }
        }
        return sum;
    }

    List<Member> nodes() {
        return nodes;
    }

    Member node(String name) {
        return nodes.stream().filter(n -> n.name().equals(name)).findFirst().orElseThrow();
    }

    List<Member> radiusServers() {
        return radiusServers;
    }

    /** {@code kill -9} of the container's main process. LazyFS dies with it: unsynced writes are gone. */
    /**
     * Replaces a member or RADIUS server running {@link Options#release} with the build under test ({@link #IMAGE}), as
     * an operator upgrades it: stopped with SIGTERM, started on the new image with the same address and, for a member,
     * the same data volume. Waits until it is ready; its log on the release is kept with the others.
     */
    Member upgrade(Member m) {
        return Reports.step("upgrade " + m.name() + " to " + IMAGE, () -> {
            saveLog(m, m.name() + "-before-upgrade.log");
            docker.stopContainerCmd(m.container().getContainerId())
                    .withTimeout(30)
                    .exec();
            m.container().stop();
            boolean member = nodes.contains(m);
            List<Member> list = member ? nodes : radiusServers;
            int index = list.indexOf(m);
            GenericContainer<?> c = member
                    ? node(Integer.parseInt(m.name().substring("node-".length())), IMAGE)
                    : radiusServer(index, IMAGE);
            c.start();
            Member upgraded = new Member(m.name(), m.ip(), c);
            list.set(index, upgraded);
            awaitReady(List.of(upgraded), Duration.ofSeconds(90));
            return upgraded;
        });
    }

    private Path logDir() {
        return Path.of(System.getProperty("radiusward.logs.dir", "target/container-logs"))
                .resolve(testName);
    }

    private void saveLog(Member m, String file) {
        try {
            Files.createDirectories(logDir());
            Files.writeString(logDir().resolve(file), m.container().getLogs());
        } catch (IOException | RuntimeException e) {
            System.err.println("could not save the log of " + m.name() + ": " + e);
        }
    }

    void kill(Member m) {
        Reports.step("kill -9 " + m.name(), () -> {
            docker.killContainerCmd(m.container().getContainerId())
                    .withSignal("KILL")
                    .exec();
        });
    }

    /** Starts a killed container again (same filesystem, same address). */
    void restart(Member m) {
        Reports.step("restart " + m.name(), () -> {
            docker.startContainerCmd(m.container().getContainerId()).exec();
        });
    }

    /** All three members lose power at once, then come back. */
    void powerLoss() {
        Reports.step("power loss of every member", () -> {
            nodes.parallelStream().forEach(this::kill);
            nodes.parallelStream().forEach(this::restart);
        });
    }

    /** Drops all traffic between {@code m} and the given addresses, both directions (iptables in {@code m}). */
    void isolate(Member m, List<String> peers) {
        Reports.step("isolate " + m.name() + " from " + peers, () -> {
            for (String peer : peers) {
                execOrFail(m.container(), "iptables", "-A", "INPUT", "-s", peer, "-j", "DROP");
                execOrFail(m.container(), "iptables", "-A", "OUTPUT", "-d", peer, "-j", "DROP");
            }
        });
    }

    /** Runs {@code sh -c <command>} in a member or RADIUS server container (as root in the test image). */
    ExecResult shell(Member m, String command) {
        return exec(m.container(), "sh", "-c", command);
    }

    void heal(Member m) {
        Reports.step("heal " + m.name(), () -> execOrFail(m.container(), "iptables", "-F"));
    }

    boolean oomKilled(Member m) {
        InspectContainerResponse.ContainerState state = docker.inspectContainerCmd(
                        m.container().getContainerId())
                .exec()
                .getState();
        return Boolean.TRUE.equals(state.getOOMKilled());
    }

    boolean running(Member m) {
        return Boolean.TRUE.equals(docker.inspectContainerCmd(m.container().getContainerId())
                .exec()
                .getState()
                .getRunning());
    }

    /**
     * Memory of a container from its cgroup (v2): {@code anon} (heap, metaspace, native) and {@code shmem}
     * ({@code /dev/shm}: Aeron buffers) cannot be reclaimed; {@code file} is page cache the kernel drops under
     * pressure; {@code peak} is the highest usage including cache since the container started.
     */
    record Memory(long anon, long shmem, long file, long peak, long limit) {
        long unreclaimable() {
            return anon + shmem;
        }

        @Override
        public String toString() {
            return String.format(
                    "anon %d MiB + shmem %d MiB = %d MiB of %d MiB (cache %d MiB, peak incl. cache %d MiB)",
                    anon >> 20, shmem >> 20, unreclaimable() >> 20, limit >> 20, file >> 20, peak >> 20);
        }
    }

    Memory memory(Member m) {
        ExecResult r = shell(
                m,
                "cat /sys/fs/cgroup/memory.peak /sys/fs/cgroup/memory.max; "
                        + "grep -E '^(anon|shmem|file) ' /sys/fs/cgroup/memory.stat");
        Map<String, Long> v = new LinkedHashMap<>();
        String[] lines = r.getStdout().trim().split("\n");
        v.put("peak", Long.parseLong(lines[0].trim()));
        v.put("max", lines[1].trim().equals("max") ? Long.MAX_VALUE : Long.parseLong(lines[1].trim()));
        for (int i = 2; i < lines.length; i++) {
            String[] kv = lines[i].trim().split(" ");
            v.put(kv[0], Long.parseLong(kv[1]));
        }
        return new Memory(
                v.getOrDefault("anon", 0L),
                v.getOrDefault("shmem", 0L),
                v.getOrDefault("file", 0L),
                v.get("peak"),
                v.get("max"));
    }

    /** {@code /state} of a member or RADIUS server, or {@code null} if it does not answer. */
    Map<String, String> state(Member m) {
        ExecResult r = radiusward("probe", "http://" + m.ip() + ":9090/state");
        if (r.getExitCode() != 0) {
            return null;
        }
        Map<String, String> fields = new LinkedHashMap<>();
        Matcher s = STRING_FIELD.matcher(r.getStdout());
        while (s.find()) {
            fields.put(s.group(1), s.group(2));
        }
        Matcher n = NUMBER_FIELD.matcher(r.getStdout());
        while (n.find()) {
            fields.put(n.group(1), n.group(2));
        }
        return fields;
    }

    boolean ready(Member m) {
        return radiusward("probe", "http://" + m.ip() + ":9090/ready").getExitCode() == 0;
    }

    void awaitReady(List<Member> members, Duration timeout) {
        long deadline = System.nanoTime() + timeout.toNanos();
        for (Member m : members) {
            while (!ready(m)) {
                if (System.nanoTime() > deadline) {
                    throw new IllegalStateException(m.name() + " not ready after " + timeout);
                }
                sleep(250);
            }
        }
    }

    /** The member that reports itself leader, waiting up to {@code timeout}. */
    Member awaitLeader(Duration timeout) {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            for (Member n : nodes) {
                String out =
                        radiusward("probe", "http://" + n.ip() + ":9090/state").getStdout();
                Matcher role = ROLE.matcher(out);
                if (role.find() && role.group(1).equals("LEADER")) {
                    return n;
                }
            }
            sleep(200);
        }
        throw new IllegalStateException("no leader after " + timeout);
    }

    /** A leader other than {@code old}, waiting up to {@code timeout} (e.g. after cutting {@code old} off). */
    Member awaitLeaderOtherThan(Member old, Duration timeout) {
        long deadline = System.nanoTime() + timeout.toNanos();
        while (System.nanoTime() < deadline) {
            for (Member n : nodes) {
                Map<String, String> s = n == old ? null : state(n);
                if (s != null && "LEADER".equals(s.get("role"))) {
                    return n;
                }
            }
            sleep(200);
        }
        throw new IllegalStateException("no leader other than " + old.name() + " after " + timeout);
    }

    /** Waits until every member reports the same applied count and state digest. */
    void awaitConverged(Duration timeout) {
        long deadline = System.nanoTime() + timeout.toNanos();
        String last = "";
        while (System.nanoTime() < deadline) {
            List<String> digests = new ArrayList<>();
            for (Member n : nodes) {
                Map<String, String> s = state(n);
                digests.add(s == null ? "down" : s.get("applied") + "/" + s.get("stateDigest"));
            }
            last = digests.toString();
            if (!digests.contains("down") && digests.stream().distinct().count() == 1) {
                return;
            }
            sleep(500);
        }
        throw new IllegalStateException("members did not converge: " + last);
    }

    /** Runs {@code radiusward <args>} in the tools container. */
    ExecResult radiusward(String... args) {
        String[] command = new String[args.length + 1];
        command[0] = "radiusward";
        System.arraycopy(args, 0, command, 1, args.length);
        return exec(tools, command);
    }

    /** {@code radclient load} against both RADIUS servers with an acknowledgement log in the tools container. */
    LoadResult load(int nas, int sessions, int rate, Duration duration, String ackLog) {
        return load(nas, sessions, rate, duration, ackLog, 0);
    }

    /** As above, numbering sessions from {@code firstSession} (distinct sessions for consecutive loads). */
    LoadResult load(int nas, int sessions, int rate, Duration duration, String ackLog, int firstSession) {
        return load(nas, sessions, rate, duration, ackLog, firstSession, null);
    }

    /** As above, every NAS adding the attributes of {@code vendor} presets ({@code radclient load --vendor}). */
    LoadResult load(
            int nas, int sessions, int rate, Duration duration, String ackLog, int firstSession, String vendor) {
        return Reports.step(
                "load: " + sessions + " sessions, " + rate + "/s for " + duration.toSeconds() + " s"
                        + (vendor == null ? "" : ", vendor " + vendor),
                () -> runLoad(nas, sessions, rate, duration, ackLog, firstSession, vendor));
    }

    private LoadResult runLoad(
            int nas, int sessions, int rate, Duration duration, String ackLog, int firstSession, String vendor) {
        List<String> args = new ArrayList<>(List.of(
                "radclient",
                "load",
                "--server",
                SERVERS,
                "--secret",
                SECRET,
                "--nas",
                Integer.toString(nas),
                "--sessions",
                Integer.toString(sessions),
                "--rate",
                Integer.toString(rate),
                "--duration",
                duration.toSeconds() + "s",
                "--interim",
                "5s",
                "--retry-other-server",
                "--first-session",
                Integer.toString(firstSession),
                "--ack-log",
                ackLog));
        if (vendor != null) {
            args.addAll(List.of("--vendor", vendor));
        }
        ExecResult r = radiusward(args.toArray(String[]::new));
        System.out.println(r.getStdout());
        Reports.attach("radclient load", r.getStdout());
        return LoadResult.parse(r.getStdout());
    }

    /** {@code radiusward admin verify-acks}: every acknowledged event must be in the replicated state. */
    ExecResult verifyAcks(String ackLog) {
        ExecResult r = radiusward(
                "admin",
                "verify-acks",
                "--members",
                MEMBERS,
                "--egress-host",
                TOOLS_IP,
                "--ack-log",
                ackLog,
                "--nas-id",
                Integer.toString(NAS_ID));
        System.out.println(r.getStdout() + r.getStderr());
        return r;
    }

    private static ExecResult exec(GenericContainer<?> c, String... command) {
        try {
            return c.execInContainer(StandardCharsets.UTF_8, command);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    private static void execOrFail(GenericContainer<?> c, String... command) {
        ExecResult r = exec(c, command);
        if (r.getExitCode() != 0) {
            throw new IllegalStateException(String.join(" ", command) + ": " + r.getStderr());
        }
    }

    static void sleep(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    /** Saves every container's log under {@code target/container-logs/<test>/}, then removes everything. */
    @Override
    public void close() {
        Path dir = logDir();
        savedLogs.add(dir);
        List<Member> all = new ArrayList<>(nodes);
        all.addAll(radiusServers);
        for (Member m : all) {
            try {
                if (m.container().getContainerId() != null) {
                    Files.createDirectories(dir);
                    String log = options.systemd()
                            // radiusward logs to the journal under systemd; the container log is only the boot
                            ? exec(m.container(), "journalctl", "--no-pager", "-o", "short-iso", "-u", unit(m))
                                    .getStdout()
                            : m.container().getLogs();
                    Files.writeString(dir.resolve(m.name() + ".log"), log);
                }
            } catch (IOException | RuntimeException e) {
                System.err.println("could not save the log of " + m.name() + ": " + e);
            }
        }
        all.forEach(m -> m.container().stop());
        for (String volume : volumes.values()) {
            try {
                docker.removeVolumeCmd(volume).exec();
            } catch (RuntimeException e) {
                System.err.println("could not remove volume " + volume + ": " + e);
            }
        }
        tools.stop();
        if (postgres != null) {
            postgres.stop();
        }
        if (kafka != null) {
            try {
                Files.createDirectories(dir);
                Files.writeString(dir.resolve("kafka.log"), kafka.getLogs());
            } catch (IOException | RuntimeException e) {
                System.err.println("could not save the log of kafka: " + e);
            }
            kafka.stop();
        }
        network.close();
    }
}

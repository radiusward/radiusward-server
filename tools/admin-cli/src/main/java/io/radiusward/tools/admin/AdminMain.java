/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.admin;

import io.radiusward.common.config.Config;
import io.radiusward.export.ExportedSessions;
import io.radiusward.export.SinkContext;
import io.radiusward.export.SinkProvider;
import io.radiusward.export.SqlMigrations;
import io.radiusward.exporter.ExportConfig;
import io.radiusward.exporter.Exporter;
import io.radiusward.exporter.SinkConfig;
import io.radiusward.sink.postgres.PostgresSink;
import io.radiusward.units.Units;
import java.io.PrintStream;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/**
 * {@code radiusward admin}: the replicated state, sinks and export checks.
 *
 * <pre>
 * admin state          --members h0,h1,h2 [--base-port 9000] [--egress-host localhost]
 * admin verify-acks    --members ... --ack-log acks.csv --nas-id 1001
 * admin sinks          --members ...
 * admin resync         --members ... --sink pg --position 0
 * admin activate-version --members ... --version 6
 * admin export-schema  [--type postgres|config]
 * admin verify-export  --jdbc-url ... [--jdbc-user u --jdbc-password p] --ack-log acks.csv --nas-id 1001 [--members ...]
 *                      | --config cluster.properties --sink stream --ack-log acks.csv --nas-id 1001 [--members ...]
 * admin verify-export  (--jdbc-url ... | --config ... --sink ...) --tacacs-ack-log acks.csv --nas-id 1001
 * </pre>
 *
 * <p>{@code verify-acks} and {@code verify-export} take {@code --identity nas-identifier} when the NAS entry tells
 * apart the devices behind it by NAS-Identifier (ADR 0019), like the load generator's simulated NAS.
 */
public final class AdminMain {

    static final int EXIT_OK = 0;
    static final int EXIT_FAILED = 1;
    static final int EXIT_DENIED = 3;
    static final int EXIT_USAGE = 64;

    private AdminMain() {}

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    /** Runs one command; returns the exit code. Public for embedding and tests. */
    public static int run(String[] args, PrintStream out, PrintStream err) {
        if (args.length == 0) {
            err.println(usage());
            return EXIT_USAGE;
        }
        String command = args[0];
        Map<String, String> o;
        try {
            o = parse(Arrays.copyOfRange(args, 1, args.length));
            switch (command) {
                case "state", "sinks" -> need(o, "members");
                case "verify-acks" -> need(o, "members", "ack-log", "nas-id");
                case "resync" -> need(o, "members", "sink", "position");
                case "activate-version" -> need(o, "members", "version");
                case "verify-export" -> {
                    if (o.containsKey("tacacs-ack-log")) {
                        need(o, "nas-id");
                        if (o.containsKey("members") || o.containsKey("ack-log")) {
                            throw new IllegalArgumentException(
                                    "--tacacs-ack-log: without --members and --ack-log (the cluster keeps no records)");
                        }
                    } else {
                        need(o, "ack-log", "nas-id");
                    }
                    if (!o.containsKey("jdbc-url")) {
                        need(o, "config", "sink");
                    }
                }
                case "export-schema" -> {}
                case "tacacs-check" -> need(o, "rules", "user", "device");
                case "disconnect", "coa" -> {
                    need(o, "server");
                    if (command.equals("coa")) {
                        need(o, "attributes");
                    }
                    coaTarget(o);
                    coaToken(o);
                }
                default -> throw new IllegalArgumentException("unknown command " + command);
            }
            byDevice(o);
        } catch (IllegalArgumentException e) {
            err.println("admin: " + e.getMessage());
            err.println(usage());
            return EXIT_USAGE;
        }
        try {
            return switch (command) {
                case "export-schema" -> exportSchema(o, out, err);
                case "tacacs-check" -> tacacsCheck(o, out);
                case "verify-export" -> verifyExport(o, out);
                case "disconnect", "coa" -> coa(command, o, out);
                default -> withCluster(command, o, out);
            };
        } catch (Exception e) {
            err.println("admin: " + e.getMessage());
            return EXIT_FAILED;
        }
    }

    /**
     * A dry run of the TACACS+ authorization rules (ADR 0070): which rule decides a user (with the groups given, as
     * the identity stores would report them), a device and a command, or a shell's start without {@code --command}.
     * The rules are read as the RADIUS server reads them, except that device names are not checked against NAS
     * entries. Exit 0 when permitted, 3 when denied.
     */
    static int tacacsCheck(Map<String, String> o, PrintStream out) {
        io.radiusward.server.TacacsRules rules =
                io.radiusward.server.TacacsRules.read(java.nio.file.Path.of(o.get("rules")), device -> true);
        java.util.List<String> groups = o.containsKey("groups")
                ? Arrays.stream(o.get("groups").split(","))
                        .map(String::trim)
                        .filter(g -> !g.isEmpty())
                        .toList()
                : java.util.List.of();
        String[] words = o.getOrDefault("command", "").trim().split("\\s+");
        String cmd = words[0];
        java.util.List<String> args = Arrays.asList(words).subList(1, words.length);
        io.radiusward.server.TacacsRules.Decision d =
                rules.decide(o.get("user"), groups, o.get("device"), o.getOrDefault("service", "shell"), cmd, args);
        out.println((d.permitted() ? "PERMIT" : "DENY") + " " + d.reason()
                + (d.arguments().isEmpty() ? "" : " " + String.join(" ", d.arguments())));
        return d.permitted() ? EXIT_OK : EXIT_DENIED;
    }

    /**
     * CoA and Disconnect through a RADIUS server's API (ADR 0036): the RADIUS server finds the sessions in the cluster and sends
     * the requests to their NAS. The token is {@code --token} or {@code RADIUSWARD_COA_API_TOKEN}.
     */
    private static int coa(String command, Map<String, String> o, PrintStream out) throws Exception {
        String target = coaTarget(o);
        String token = coaToken(o);
        String radiusServer = o.get("server");
        int end = radiusServer.length();
        while (end > 0 && radiusServer.charAt(end - 1) == '/') { // trailing slashes, without a backtracking regex
            end--;
        }
        radiusServer = radiusServer.substring(0, end);
        java.net.http.HttpRequest request = java.net.http.HttpRequest.newBuilder(java.net.URI.create(
                        radiusServer + "/coa/" + (command.equals("coa") ? "update" : "disconnect") + "?" + target))
                .header("Authorization", "Bearer " + token)
                .timeout(java.time.Duration.ofSeconds(60))
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString(o.getOrDefault("attributes", "")))
                .build();
        java.net.http.HttpResponse<String> response;
        try (java.net.http.HttpClient client = java.net.http.HttpClient.newHttpClient()) {
            response = client.send(request, java.net.http.HttpResponse.BodyHandlers.ofString());
        }
        out.println(response.body());
        boolean allAcknowledged = response.statusCode() == 200
                && !response.body().matches("(?s).*\"result\":\"(nak|timeout|unreachable)\".*");
        return allAcknowledged ? EXIT_OK : EXIT_FAILED;
    }

    /** The sessions a CoA or Disconnect is for, as the API's query; a usage error if neither form is given. */
    static String coaTarget(Map<String, String> o) {
        if (o.containsKey("user")) {
            String user = "user=" + java.net.URLEncoder.encode(o.get("user"), java.nio.charset.StandardCharsets.UTF_8);
            return o.containsKey("virtual-server") // the user of that virtual server (ADR 0074)
                    ? user + "&virtual-server="
                            + java.net.URLEncoder.encode(
                                    o.get("virtual-server"), java.nio.charset.StandardCharsets.UTF_8)
                    : user;
        }
        if (o.containsKey("nas") && o.containsKey("session")) {
            return "nas=" + java.net.URLEncoder.encode(o.get("nas"), java.nio.charset.StandardCharsets.UTF_8)
                    + "&session="
                    + java.net.URLEncoder.encode(o.get("session"), java.nio.charset.StandardCharsets.UTF_8);
        }
        throw new IllegalArgumentException("--user <name>, or --nas <entry> --session <Acct-Session-Id>");
    }

    private static String coaToken(Map<String, String> o) {
        String token = o.getOrDefault("token", System.getenv("RADIUSWARD_COA_API_TOKEN"));
        if (token == null || token.isBlank()) {
            throw new IllegalArgumentException("--token or RADIUSWARD_COA_API_TOKEN");
        }
        return token;
    }

    private static AdminClient cluster(Map<String, String> o) {
        return new AdminClient(
                Units.list(o.get("members")),
                Integer.parseInt(o.getOrDefault("base-port", "9000")),
                o.getOrDefault("egress-host", "localhost"));
    }

    private static int withCluster(String command, Map<String, String> o, PrintStream out) throws Exception {
        try (AdminClient admin = cluster(o)) {
            switch (command) {
                case "sinks" -> {
                    printSinks(admin.sinks(), out);
                    return EXIT_OK;
                }
                case "resync" -> {
                    AdminClient.Sinks sinks = admin.resync(o.get("sink"), Long.parseLong(o.get("position")));
                    if (sinks.sinks().stream().noneMatch(s -> s.name().equals(o.get("sink")))) {
                        out.println("unknown sink " + o.get("sink"));
                        return EXIT_FAILED;
                    }
                    out.println(
                            "resync of " + o.get("sink") + " from log position " + o.get("position") + " requested");
                    printSinks(sinks, out);
                    return EXIT_OK;
                }
                case "activate-version" -> {
                    AdminClient.Activation a = admin.activateVersion(Integer.parseInt(o.get("version")));
                    out.println("result=" + a.result());
                    out.println("activeVersion=" + a.activeVersion());
                    out.println("lowestSupportedVersion=" + a.lowestSupportedVersion());
                    return a.result() == io.radiusward.protocol.ActivationResult.ACTIVATED ? EXIT_OK : EXIT_FAILED;
                }
                default -> {}
            }
            AdminClient.State state = admin.state();
            out.println("applied=" + state.applied());
            out.println("duplicates=" + state.duplicates());
            out.println("stale=" + state.stale());
            out.println("rejected=" + state.rejected());
            out.println("active=" + state.active());
            out.println("stopped=" + state.stopped());
            out.println("digest=" + Long.toHexString(state.digest()));
            out.println("stateVersion=" + state.activeVersion());
            out.println("lowestSupportedVersion=" + state.lowestSupportedVersion());
            if (command.equals("state")) {
                return EXIT_OK;
            }
            AckVerifier.Report report = AckVerifier.verify(
                    Path.of(o.get("ack-log")), Integer.parseInt(o.get("nas-id")), byDevice(o), admin::session);
            return report(report, out);
        }
    }

    private static void printSinks(AdminClient.Sinks sinks, PrintStream out) {
        out.printf(
                "%-16s %14s %14s %6s %6s %8s %8s %6s%n",
                "sink", "checkpoint", "lag_bytes", "owner", "epoch", "required", "detached", "resync");
        for (AdminClient.SinkInfo s : sinks.sinks()) {
            out.printf(
                    "%-16s %14d %14d %6d %6d %8s %8s %6s%n",
                    s.name(),
                    s.checkpoint(),
                    Math.max(0, sinks.logPosition() - s.checkpoint()),
                    s.owner(),
                    s.epoch(),
                    s.required(),
                    s.detached(),
                    s.resyncPending());
        }
    }

    private static int exportSchema(Map<String, String> o, PrintStream out, PrintStream err) {
        String type = o.getOrDefault("type", "postgres");
        if (type.equals("config")) { // the RADIUS servers' configuration database (ADR 0074, V6a)
            out.print(io.radiusward.server.ConfigDatabaseSchema.script());
            return EXIT_OK;
        }
        if (!type.equals("postgres")) {
            err.println("admin: export-schema knows the built-in sink types: postgres; and config, the RADIUS servers'"
                    + " configuration database");
            return EXIT_USAGE;
        }
        out.print(SqlMigrations.script(PostgresSink.migrations()));
        return EXIT_OK;
    }

    private static int verifyExport(Map<String, String> o, PrintStream out) throws Exception {
        if (!o.containsKey("jdbc-url")) {
            return verifySink(o, out);
        }
        try (Connection db = DriverManager.getConnection(
                o.get("jdbc-url"), o.getOrDefault("jdbc-user", null), o.getOrDefault("jdbc-password", null))) {
            if (o.containsKey("tacacs-ack-log")) {
                try (io.radiusward.export.ExportedSessions table = TacacsExportVerifier.tacacsAccounting(db)) {
                    return tacacsReport(o, table, "tacacs_accounting", out);
                }
            }
            AckVerifier.Report report;
            if (o.containsKey("members")) {
                try (AdminClient admin = cluster(o)) {
                    report = ExportVerifier.verify(
                            Path.of(o.get("ack-log")),
                            Integer.parseInt(o.get("nas-id")),
                            byDevice(o),
                            db,
                            admin::session);
                }
            } else {
                report = ExportVerifier.verify(
                        Path.of(o.get("ack-log")), Integer.parseInt(o.get("nas-id")), byDevice(o), db, null);
            }
            return report(report, out);
        }
    }

    /** TACACS+ records of the ack log of {@code radclient tacacs load} against the export (ADR 0070). */
    private static int tacacsReport(
            Map<String, String> o, io.radiusward.export.ExportedSessions exported, String where, PrintStream out)
            throws Exception {
        AckVerifier.Report report = TacacsExportVerifier.verify(
                Path.of(o.get("tacacs-ack-log")), Integer.parseInt(o.get("nas-id")), exported, where);
        report.lost().stream().limit(20).forEach(line -> out.println("lost " + line));
        out.println("records=" + report.sessions());
        out.println("lost=" + report.lost().size());
        return report.ok() ? EXIT_OK : EXIT_FAILED;
    }

    private static int report(AckVerifier.Report report, PrintStream out) {
        report.lost().stream().limit(20).forEach(line -> out.println("lost " + line));
        out.println("sessions=" + report.sessions());
        out.println("lost=" + report.lost().size());
        return report.ok() ? EXIT_OK : EXIT_FAILED;
    }

    /** {@code --identity}: {@code source-ip} (default) or {@code nas-identifier}. */
    private static boolean byDevice(Map<String, String> o) {
        String identity = o.getOrDefault("identity", "source-ip");
        return switch (identity) {
            case "source-ip" -> false;
            case "nas-identifier" -> true;
            default -> throw new IllegalArgumentException("--identity: expected source-ip or nas-identifier");
        };
    }

    /**
     * {@code verify-export --config <the members' file> --sink <name>}: the sink's type, settings and plug-in directory
     * from the members' configuration, the sink read back through its plug-in ({@code SinkProvider.exportedSessions}),
     * so its client libraries stay in the plug-in and out of radiusward.jar.
     */
    private static int verifySink(Map<String, String> o, PrintStream out) throws Exception {
        String name = o.get("sink");
        ExportConfig export = ExportConfig.from(Config.load(Path.of(o.get("config"))));
        SinkConfig sink = export.sinks().stream()
                .filter(s -> s.name().equals(name))
                .findFirst()
                .orElseThrow(() ->
                        new IllegalArgumentException("--sink " + name + ": not in export.sinks of " + o.get("config")));
        SinkProvider provider = Exporter.providers(export.pluginsDir()).get(sink.type());
        if (provider == null) {
            throw new IllegalArgumentException("sink." + name + ".type: unknown sink type \"" + sink.type()
                    + "\" (plug-ins from " + export.pluginsDir() + ")");
        }
        // as on a member's sink thread: the plug-in's libraries find their classes through the context loader
        Thread thread = Thread.currentThread();
        ClassLoader previous = thread.getContextClassLoader();
        thread.setContextClassLoader(provider.getClass().getClassLoader());
        ExportedSessions opened;
        try {
            opened = provider.exportedSessions(new SinkContext(name, -1, sink.settings(), null));
        } catch (UnsupportedOperationException e) {
            thread.setContextClassLoader(previous);
            throw new UnsupportedOperationException(
                    e.getMessage() + (sink.type().equals("postgres") ? "; for the PostgreSQL sink use --jdbc-url" : ""),
                    e);
        }
        try (ExportedSessions exported = opened) {
            String where = sink.type() + " sink " + name;
            if (o.containsKey("tacacs-ack-log")) {
                return tacacsReport(o, exported, where, out);
            }
            AckVerifier.Report report;
            if (o.containsKey("members")) {
                try (AdminClient admin = cluster(o)) {
                    report = ExportVerifier.verify(
                            Path.of(o.get("ack-log")),
                            Integer.parseInt(o.get("nas-id")),
                            byDevice(o),
                            exported,
                            where,
                            where,
                            admin::session);
                }
            } else {
                report = ExportVerifier.verify(
                        Path.of(o.get("ack-log")),
                        Integer.parseInt(o.get("nas-id")),
                        byDevice(o),
                        exported,
                        where,
                        where,
                        null);
            }
            return report(report, out);
        } finally {
            thread.setContextClassLoader(previous);
        }
    }

    private static void need(Map<String, String> o, String... keys) {
        for (String k : keys) {
            if (!o.containsKey(k)) {
                throw new IllegalArgumentException("--" + k + " is required");
            }
        }
    }

    static Map<String, String> parse(String[] args) {
        Map<String, String> options = new HashMap<>();
        for (int i = 0; i < args.length; i++) {
            if (!args[i].startsWith("--") || i + 1 == args.length) {
                throw new IllegalArgumentException("expected --option value, got " + args[i]);
            }
            options.put(args[i].substring(2), args[++i]);
        }
        return options;
    }

    static String usage() {
        return """
                usage: admin state          --members h0,h1,h2 [--base-port 9000] [--egress-host <reachable own address>]
                       admin verify-acks    --members ... --ack-log <acks.csv> --nas-id <id>
                       admin sinks          --members ...
                       admin resync         --members ... --sink <name> --position <log position>
                       admin activate-version --members ... --version <n>   (after every member runs a release with n)
                       admin export-schema  [--type postgres|config]   (full SQL for DBAs, schema.manage=none)
                       admin verify-export  --jdbc-url <url> [--jdbc-user u --jdbc-password p] --ack-log <acks.csv>
                                            --nas-id <id> [--members ...]   (sessions in the database vs. acks/cluster)
                                            | --config <members' file> --sink <name> --ack-log ... --nas-id ...
                                            (a sink read back through its plug-in, e.g. Kafka)
                                            | ... --tacacs-ack-log <acks.csv> --nas-id <device id>
                                            (TACACS+ records of radclient tacacs load: acknowledged ones exported once)
                       verify-acks/verify-export: [--identity nas-identifier] when the NAS entry identifies devices
                       admin disconnect     --server http://<server>:<management port> [--token t] --user <name>
                                            [--virtual-server <name>]  (default: default's users)
                                            | --nas <entry> --session <Acct-Session-Id>   (Disconnect-Request, RFC 5176)
                       admin coa            --server ... [--token t] --user <name> --attributes 'Session-Timeout = 600'
                       disconnect/coa: the server's coa.api.token, or RADIUSWARD_COA_API_TOKEN
                       admin tacacs-check   --rules <tacacs.rules> --user <name> [--groups g1,g2] --device <NAS entry>
                                            [--command 'show running-config'] [--service shell]
                                            (which rule decides; no --command: a shell's start)
                exit: 0 ok (tacacs-check: permitted), 1 something missing or no answer, 3 denied, 64 usage""";
    }
}

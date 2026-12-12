/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import io.radiusward.client.TacacsClient;
import io.radiusward.tacacs.codec.Tacacs;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

/**
 * {@code radclient tacacs login|author|acct}: one TACACS+ request as a network device sends it (ADR 0070), over TLS
 * 1.3 with {@code --tls-*} (port 300) or plain TACACS+ with {@code --key} (port 49), and the answer printed;
 * {@code radclient tacacs load}: accounting tasks under load ({@link TacacsLoad}).
 */
final class TacacsCommand {

    private final PrintStream out;

    TacacsCommand(PrintStream out) {
        this.out = out;
    }

    int run(Options o) throws IOException {
        String action = o.positional("login|author|acct|load");
        boolean tls = o.has("tls-ca");
        if (tls == o.has("key")) {
            throw new UsageException("either --key (plain TACACS+) or --tls-ca (TACACS+ over TLS)");
        }
        InetSocketAddress server = o.server(tls ? 300 : 49);
        Duration timeout = o.duration("timeout", Duration.ofSeconds(5));
        String port = o.value("port", "tty0");
        String remoteAddress = o.value("remote-address", "");
        if (action.equals("load")) {
            client(o, tls, server).close(); // the TLS settings checked once, before the run
            return TacacsLoad.run(
                    o, () -> client(o, tls, server).timeout(timeout).line(port, remoteAddress), out);
        }
        String user = o.required("user");
        String[] args = o.values("arg").toArray(String[]::new);
        try (TacacsClient client = client(o, tls, server)) {
            client.timeout(timeout).line(port, remoteAddress);
            TacacsClient.Reply reply = switch (action) {
                case "login" -> login(o, client, user);
                case "author" -> client.authorize(user, args);
                case "acct" -> client.account(acctFlags(o.value("acct", "start")), user, args);
                default -> throw new UsageException("tacacs: unknown action " + action);
            };
            print(reply);
            return reply.passed() ? RadClient.EXIT_OK : RadClient.EXIT_NOT_ACCEPTED;
        }
    }

    private static TacacsClient client(Options o, boolean tls, InetSocketAddress server) {
        String host = server.getHostString();
        if (!tls) {
            return TacacsClient.plain(host, server.getPort(), o.required("key"));
        }
        try {
            return TacacsClient.tls(
                    host,
                    server.getPort(),
                    io.radiusward.units.Pem.clientContext(
                            "TLS", o.path("tls-cert"), o.path("tls-key"), Path.of(o.required("tls-ca"))));
        } catch (IOException | java.security.GeneralSecurityException e) {
            throw new UsageException("--tls-*: " + e.getMessage());
        }
    }

    private static TacacsClient.Reply login(Options o, TacacsClient client, String user) throws IOException {
        String password = o.required("password");
        if (o.has("enable")) {
            return client.enable(user, o.integer("enable", 15), password);
        }
        return switch (o.value("method", "pap")) {
            case "pap" -> client.pap(user, password);
            case "chap" -> client.chap(user, password);
            case "mschap" -> client.msChap(user, password);
            case "mschapv2" -> client.msChapV2(user, password);
            case "ascii" -> client.login(user, password, o.value("code", null));
            default -> throw new UsageException("--method: pap, chap, mschap, mschapv2 or ascii");
        };
    }

    static int acctFlags(String record) {
        return switch (record) {
            case "start" -> Tacacs.ACCT_FLAG_START;
            case "stop" -> Tacacs.ACCT_FLAG_STOP;
            case "watchdog" -> Tacacs.ACCT_FLAG_WATCHDOG;
            default -> throw new UsageException("--acct: start, stop or watchdog");
        };
    }

    private void print(TacacsClient.Reply reply) {
        out.println(status(reply.type(), reply.status())
                + (reply.serverMessage().isEmpty() ? "" : " (" + reply.serverMessage() + ")"));
        List<String> arguments = reply.arguments();
        arguments.forEach(a -> out.println("  " + a));
    }

    /** A status by its RFC 8907 name. */
    static String status(int type, int status) {
        return switch (type) {
            case Tacacs.TYPE_AUTHENTICATION ->
                switch (status) {
                    case Tacacs.AUTHEN_STATUS_PASS -> "PASS";
                    case Tacacs.AUTHEN_STATUS_FAIL -> "FAIL";
                    case Tacacs.AUTHEN_STATUS_ERROR -> "ERROR";
                    case Tacacs.AUTHEN_STATUS_RESTART -> "RESTART";
                    case Tacacs.AUTHEN_STATUS_FOLLOW -> "FOLLOW";
                    default -> "status " + status;
                };
            case Tacacs.TYPE_AUTHORIZATION ->
                switch (status) {
                    case Tacacs.AUTHOR_STATUS_PASS_ADD -> "PASS_ADD";
                    case Tacacs.AUTHOR_STATUS_PASS_REPL -> "PASS_REPL";
                    case Tacacs.AUTHOR_STATUS_FAIL -> "FAIL";
                    case Tacacs.AUTHOR_STATUS_ERROR -> "ERROR";
                    default -> "status " + status;
                };
            default ->
                switch (status) {
                    case Tacacs.ACCT_STATUS_SUCCESS -> "SUCCESS";
                    case Tacacs.ACCT_STATUS_ERROR -> "ERROR";
                    default -> "status " + status;
                };
        };
    }
}

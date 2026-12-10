/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import io.radiusward.radius.dictionary.Dictionary;
import io.radiusward.radius.dictionary.DictionaryLoader;
import io.radiusward.radius.dictionary.ParseMode;
import io.radiusward.units.Units;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ThreadLocalRandom;

/** Minimal {@code --key value} / {@code --flag} parser. */
final class Options {
    final String command;
    private final List<String> positional = new ArrayList<>();
    private final Map<String, List<String>> values = new java.util.HashMap<>();

    private static final List<String> FLAGS = List.of(
            "message-authenticator",
            "retry-other-server",
            "no-stop",
            "fixture",
            "anonymise",
            "shared-session-ids",
            "eap-resume");

    private Options(String command) {
        this.command = command;
    }

    static Options parse(String[] args) {
        Options o = new Options(args[0]);
        for (int i = 1; i < args.length; i++) {
            String arg = args[i];
            if (arg.startsWith("--")) {
                String key = arg.substring(2);
                if (FLAGS.contains(key)) {
                    o.values.computeIfAbsent(key, k -> new ArrayList<>()).add("true");
                } else {
                    if (i + 1 >= args.length) {
                        throw new UsageException(arg + " needs a value");
                    }
                    o.values.computeIfAbsent(key, k -> new ArrayList<>()).add(args[++i]);
                }
            } else {
                o.positional.add(arg);
            }
        }
        return o;
    }

    boolean has(String key) {
        return values.containsKey(key);
    }

    boolean flag(String key) {
        return has(key);
    }

    String value(String key) {
        List<String> list = values.get(key);
        return list == null ? null : list.get(list.size() - 1);
    }

    String value(String key, String fallback) {
        String value = value(key);
        return value == null ? fallback : value;
    }

    /** A file named by an option; {@code null} when the option is not given. */
    java.nio.file.Path path(String key) {
        String value = value(key);
        return value == null ? null : java.nio.file.Path.of(value);
    }

    List<String> values(String key) {
        return values.getOrDefault(key, List.of());
    }

    /** The option's (last) value; its absence is a usage error, so the value is never {@code null}. */
    String required(String key) {
        List<String> list = values.get(key);
        if (list == null) {
            throw new UsageException("--" + key + " is required");
        }
        return list.get(list.size() - 1);
    }

    String positional(String name) {
        if (positional.isEmpty()) {
            throw new UsageException("missing <" + name + ">");
        }
        return positional.get(0);
    }

    byte[] secret() {
        return required("secret").getBytes(StandardCharsets.UTF_8);
    }

    InetSocketAddress server() {
        return server(command.equals("auth") ? 1812 : 1813);
    }

    InetSocketAddress server(int defaultPort) {
        return address(required("server"), defaultPort);
    }

    /** {@code host} or {@code host:port}, the port {@code defaultPort} when none is given. */
    static InetSocketAddress address(String server, int defaultPort) {
        int colon = server.lastIndexOf(':');
        if (colon <= 0) {
            return new InetSocketAddress(server, defaultPort);
        }
        try {
            return new InetSocketAddress(server.substring(0, colon), Integer.parseInt(server.substring(colon + 1)));
        } catch (NumberFormatException e) {
            throw new UsageException("invalid server " + server);
        }
    }

    /** A number, {@code fallback} without the option; a value that is no number names the option. */
    int integer(String key, int fallback) {
        return has(key) ? parseInt(key) : fallback;
    }

    int identifier() {
        return identifier(ThreadLocalRandom.current().nextInt(256));
    }

    int identifier(int fallback) {
        int id = has("id") ? parseInt("id") : fallback;
        if (id < 0 || id > 255) {
            throw new UsageException("--id must be 0..255");
        }
        return id;
    }

    int retries() {
        return has("retries") ? parseInt("retries") : 3;
    }

    Duration timeout() {
        return duration("timeout", Duration.ofSeconds(3));
    }

    /** A duration as in the settings ({@code 250ms}, {@code 10s}, {@code 5m}); a bare number is seconds. */
    Duration duration(String key, Duration fallback) {
        String text = value(key);
        if (text == null) {
            return fallback;
        }
        try {
            return Units.duration(text, ChronoUnit.SECONDS);
        } catch (IllegalArgumentException e) {
            throw new UsageException("--" + key + ": " + e.getMessage());
        }
    }

    Dictionary dictionary() {
        DictionaryLoader.Builder builder = DictionaryLoader.builder().addBundledFreeRadius(ParseMode.LENIENT);
        for (String dir : values("dictionary-dir")) {
            builder.addDirectory(Path.of(dir), ParseMode.LENIENT);
        }
        return builder.load();
    }

    private int parseInt(String key) {
        try {
            return Integer.parseInt(value(key));
        } catch (NumberFormatException e) {
            throw new UsageException("--" + key + " must be a number");
        }
    }
}

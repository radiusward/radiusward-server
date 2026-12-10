/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The configuration files radiusward ships (Compose, the local cluster), for tests that read them as the processes
 * do: copied into a directory of the test's with the containers' paths ({@code /etc/radiusward/},
 * {@code /opt/radiusward/}) moved into it, and the environment a Compose file gives its services.
 */
public final class ShippedConfig {

    private static final Pattern ENV =
            Pattern.compile("([A-Z][A-Z0-9_]*):\\s*(\"([^\"]*)\"|(\\$\\{[^}]*}|[^,}\\s#]+))");
    private static final Pattern DEFAULT = Pattern.compile("\\$\\{[A-Z0-9_]+:-([^}]*)}");

    private ShippedConfig() {}

    /** The repository's root: the nearest directory above the working directory with {@code deploy/compose}. */
    public static Path root() {
        Path dir = Path.of("").toAbsolutePath();
        while (dir != null && !Files.isDirectory(dir.resolve("deploy/compose"))) {
            dir = dir.getParent();
        }
        if (dir == null) {
            throw new IllegalStateException(
                    "no deploy/compose above " + Path.of("").toAbsolutePath());
        }
        return dir;
    }

    /**
     * Copies every file of {@code source} (a directory of the repository, e.g. {@code deploy/compose/config}) into
     * {@code target}, with {@code /etc/radiusward/} and {@code /opt/radiusward/} in their text moved into
     * {@code target}; returns {@code target}.
     */
    public static Path copy(String source, Path target) {
        try (Stream<Path> files = Files.list(root().resolve(source))) {
            Files.createDirectories(target);
            for (Path f : files.filter(Files::isRegularFile).toList()) {
                Files.writeString(
                        target.resolve(f.getFileName().toString()),
                        moved(Files.readString(f, StandardCharsets.UTF_8), target),
                        StandardCharsets.UTF_8);
            }
            return target;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * The environment variables Compose files set ({@code RADIUSWARD_*}, and those the configuration names such as
     * {@code NAS_SECRET}), later files over earlier ones, with {@code ${VAR:-x}} as its
     * default {@code x} and the containers' paths moved into {@code target}; {@code RADIUSWARD_IMAGE} and
     * {@code RADIUSWARD_PLUGINS} (Compose's own) left out.
     */
    public static Map<String, String> composeEnv(Path target, String... composeFiles) {
        Map<String, String> env = new LinkedHashMap<>();
        for (String file : composeFiles) {
            String text;
            try {
                text = Files.readString(root().resolve("deploy/compose").resolve(file), StandardCharsets.UTF_8);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
            Matcher m = ENV.matcher(text);
            while (m.find()) {
                String name = m.group(1);
                if (name.equals("RADIUSWARD_IMAGE") || name.equals("RADIUSWARD_PLUGINS")) {
                    continue;
                }
                String value = m.group(3) != null ? m.group(3) : m.group(4);
                Matcher d = DEFAULT.matcher(value);
                env.put(name, moved(d.matches() ? d.group(1) : value, target));
            }
        }
        return env;
    }

    private static String moved(String text, Path target) {
        return text.replace("/etc/radiusward/", target + "/").replace("/opt/radiusward/", target + "/");
    }
}

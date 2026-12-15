/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.common.config;

import io.radiusward.units.Units;
import java.io.IOException;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.temporal.ChronoUnit;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Configuration from Java properties files with environment variable overrides (ADR 0010).
 *
 * <ul>
 *   <li>Files load in order; later files override earlier ones.
 *   <li>Every key can be overridden by an environment variable: {@code cluster.node.id} →
 *       {@code RADIUSWARD_CLUSTER_NODE_ID} (upper case, every non-alphanumeric character becomes {@code _}).
 *   <li>Values may reference environment variables: {@code ${env:NAS_SECRET}} or
 *       {@code ${env:NAS_SECRET:-default}} — used for secrets.
 *   <li>Typed accessors fail with a {@link ConfigException} naming the key.
 * </ul>
 *
 * Immutable and thread-safe. Read at startup, never on the hot path.
 */
public final class Config {

    public static final String ENV_PREFIX = "RADIUSWARD_";

    private static final Pattern ENV_REFERENCE = Pattern.compile("\\$\\{env:([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?}");

    private final Map<String, String> values;
    private final Map<String, String> env;

    private Config(Map<String, String> values, Map<String, String> env) {
        this.values = Collections.unmodifiableMap(new LinkedHashMap<>(values));
        this.env = env;
    }

    /** Loads the files in order, using the process environment for overrides. */
    public static Config load(Path... files) {
        return load(List.of(files), System.getenv());
    }

    public static Config load(List<Path> files, Map<String, String> env) {
        Map<String, String> values = new LinkedHashMap<>();
        for (Path file : files) {
            Properties properties = new Properties();
            try (Reader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
                properties.load(reader);
            } catch (IOException e) {
                throw new ConfigException("cannot read configuration file " + file, e);
            }
            for (String key : new TreeSet<>(properties.stringPropertyNames())) {
                values.put(key, properties.getProperty(key).trim());
            }
        }
        return new Config(values, env);
    }

    /** Configuration from a map, with the given environment (tests, embedded use). */
    public static Config of(Map<String, String> values, Map<String, String> env) {
        return new Config(values, env);
    }

    public static Config of(Map<String, String> values) {
        return new Config(values, Map.of());
    }

    /** A copy with extra values that take precedence over the files (not over the environment). */
    public Config with(Map<String, String> overrides) {
        Map<String, String> merged = new LinkedHashMap<>(values);
        merged.putAll(overrides);
        return new Config(merged, env);
    }

    /** Environment variable that overrides {@code key}. */
    /**
     * This configuration with the keys of {@code section} (such as {@code auth.}) taken from under {@code prefix}
     * instead: {@code virtual-server.harbour.auth.stores} becomes {@code auth.stores}. A key of the section that the
     * prefix does not set is absent, never the unprefixed one: the result is all one or all the other, never a mix.
     * Keys starting with one of {@code kept} stay as they are (process-wide settings such as {@code auth.log.}).
     * Environment overrides follow: the prefixed key's own applies, the section's do not.
     */
    public Config scoped(String prefix, String section, Set<String> kept) {
        Map<String, String> merged = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : values.entrySet()) {
            String key = e.getKey();
            if (!key.startsWith(section) || keptKey(key, kept)) {
                merged.put(key, e.getValue());
            }
        }
        String from = prefix + section;
        for (Map.Entry<String, String> e : values.entrySet()) {
            String key = e.getKey();
            if (key.startsWith(from) && key.length() > from.length()) {
                String own = key.substring(prefix.length());
                String overridden = env.get(envName(key));
                merged.put(own, overridden != null ? overridden : e.getValue());
            }
        }
        Map<String, String> scopedEnv = new java.util.HashMap<>(env);
        String sectionEnv = envName(section);
        scopedEnv
                .keySet()
                .removeIf(name ->
                        name.startsWith(sectionEnv) && kept.stream().noneMatch(k -> name.startsWith(envName(k))));
        return new Config(merged, scopedEnv);
    }

    private static boolean keptKey(String key, Set<String> kept) {
        for (String k : kept) {
            if (key.startsWith(k)) {
                return true;
            }
        }
        return false;
    }

    public static String envName(String key) {
        return ENV_PREFIX + key.toUpperCase(Locale.ROOT).replaceAll("[^A-Z0-9]", "_");
    }

    // ---- raw access ----------------------------------------------------------------------------

    /** The resolved value, or {@code null} if the key is not set anywhere. */
    public String raw(String key) {
        String fromEnv = env.get(envName(key));
        String value = fromEnv != null ? fromEnv : values.get(key);
        return value == null ? null : resolve(key, value);
    }

    public boolean has(String key) {
        return raw(key) != null;
    }

    /**
     * Distinct next segments of keys below {@code prefix} from the files, e.g. {@code names("nas")} for
     * {@code nas.core.address}, {@code nas.edge.secret} → {@code [core, edge]}. Sorted.
     */
    public Set<String> names(String prefix) {
        String p = prefix.endsWith(".") ? prefix : prefix + ".";
        Set<String> names = new TreeSet<>();
        for (String key : values.keySet()) {
            if (key.startsWith(p) && key.length() > p.length()) {
                String rest = key.substring(p.length());
                int dot = rest.indexOf('.');
                names.add(dot < 0 ? rest : rest.substring(0, dot));
            }
        }
        return names;
    }

    /**
     * Every key below {@code prefix} from the files, without the prefix, with its resolved value (environment
     * overrides applied), e.g. {@code subset("sink.pg")} → {@code {url=..., batch.rows=...}}. Sorted.
     */
    public java.util.SortedMap<String, String> subset(String prefix) {
        String p = prefix.endsWith(".") ? prefix : prefix + ".";
        java.util.SortedMap<String, String> subset = new java.util.TreeMap<>();
        for (String key : values.keySet()) {
            if (key.startsWith(p) && key.length() > p.length()) {
                subset.put(key.substring(p.length()), string(key));
            }
        }
        return subset;
    }

    // ---- typed access --------------------------------------------------------------------------

    public String string(String key) {
        String value = raw(key);
        if (value == null || value.isEmpty()) {
            throw missing(key);
        }
        return value;
    }

    public String string(String key, String fallback) {
        String value = raw(key);
        return value == null || value.isEmpty() ? fallback : value;
    }

    public int integer(String key) {
        return parseInt(key, string(key));
    }

    public int integer(String key, int fallback) {
        return has(key) ? integer(key) : fallback;
    }

    public long longValue(String key) {
        String value = string(key);
        try {
            return Long.parseLong(value.replace("_", ""));
        } catch (NumberFormatException e) {
            throw invalid(key, value, "an integer");
        }
    }

    public long longValue(String key, long fallback) {
        return has(key) ? longValue(key) : fallback;
    }

    public boolean bool(String key, boolean fallback) {
        if (!has(key)) {
            return fallback;
        }
        String value = string(key);
        try {
            return Units.bool(value); // the same words as the plug-ins' settings
        } catch (IllegalArgumentException e) {
            throw invalid(key, value, "true or false");
        }
    }

    /** Durations: {@code 250ms}, {@code 10s}, {@code 5m}, {@code 2h}, {@code 1d}; a bare number means milliseconds. */
    public Duration duration(String key) {
        String value = string(key);
        try {
            return Units.duration(value, ChronoUnit.MILLIS);
        } catch (IllegalArgumentException e) {
            throw invalid(key, value, "a duration such as 500ms, 10s, 5m, 2h");
        }
    }

    public Duration duration(String key, Duration fallback) {
        return has(key) ? duration(key) : fallback;
    }

    /** Sizes in bytes: {@code 512}, {@code 64k}, {@code 4m}, {@code 1g}. */
    public long bytes(String key) {
        String value = string(key);
        try {
            return Units.bytes(value);
        } catch (IllegalArgumentException e) {
            throw invalid(key, value, "a size such as 512, 64k, 4m, 1g");
        }
    }

    public long bytes(String key, long fallback) {
        return has(key) ? bytes(key) : fallback;
    }

    /** Comma separated list, entries trimmed, empty entries dropped. */
    public List<String> list(String key) {
        return Units.list(string(key));
    }

    public List<String> list(String key, List<String> fallback) {
        return has(key) ? list(key) : fallback;
    }

    public <E extends Enum<E>> E enumValue(String key, Class<E> type, E fallback) {
        if (!has(key)) {
            return fallback;
        }
        String value = string(key);
        try {
            return Enum.valueOf(type, value.trim().toUpperCase(Locale.ROOT).replace('-', '_'));
        } catch (IllegalArgumentException e) {
            throw invalid(
                    key,
                    value,
                    "one of " + Arrays.toString(type.getEnumConstants()).toLowerCase(Locale.ROOT));
        }
    }

    // ---- helpers -------------------------------------------------------------------------------

    private String resolve(String key, String value) {
        Matcher m = ENV_REFERENCE.matcher(value);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String replacement = env.get(m.group(1));
            if (replacement == null) {
                replacement = m.group(2);
            }
            if (replacement == null) {
                throw new ConfigException(key + ": environment variable " + m.group(1) + " is not set");
            }
            m.appendReplacement(out, Matcher.quoteReplacement(replacement));
        }
        m.appendTail(out);
        return out.toString();
    }

    private int parseInt(String key, String value) {
        try {
            return Integer.parseInt(value.replace("_", ""));
        } catch (NumberFormatException e) {
            throw invalid(key, value, "an integer");
        }
    }

    private static ConfigException missing(String key) {
        return new ConfigException(key + ": required (set it in the properties file or " + envName(key) + ")");
    }

    /** An integer from {@code min} to {@code max}: {@code key: expected min to max, got "v"}. */
    public int integer(String key, int fallback, int min, int max) {
        int value = integer(key, fallback);
        if (value < min || value > max) {
            throw invalid(key, Integer.toString(value), min + " to " + max);
        }
        return value;
    }

    /** An integer of at least {@code min}, e.g. a capacity or a thread count. */
    public int atLeast(String key, int fallback, int min) {
        int value = integer(key, fallback);
        if (value < min) {
            throw invalid(key, Integer.toString(value), "at least " + min);
        }
        return value;
    }

    /** A port, 0 to 65535; 0 binds any free port (tests). */
    public int port(String key, int fallback) {
        return integer(key, fallback, 0, 65_535);
    }

    /** A duration of more than zero, e.g. a timeout or an interval. */
    public Duration positive(String key, Duration fallback) {
        Duration value = duration(key, fallback);
        if (value.isZero() || value.isNegative()) {
            throw invalid(key, string(key, fallback.toString()), "more than zero");
        }
        return value;
    }

    /**
     * One of {@code allowed}, in any case and returned as {@code allowed} spells it:
     * {@code key: expected a, b or c, got "v"}.
     */
    public String choice(String key, String fallback, String... allowed) {
        return match(key, string(key, fallback).trim(), allowed);
    }

    /** A list of which every item is one of {@code allowed}, each returned as {@code allowed} spells it. */
    public List<String> choices(String key, List<String> fallback, String... allowed) {
        List<String> values = new java.util.ArrayList<>();
        for (String value : list(key, fallback)) {
            values.add(match(key, value, allowed));
        }
        return List.copyOf(values);
    }

    /** An optional file: its path, or {@code null} when the key is unset or blank. */
    public Path optionalPath(String key) {
        String value = string(key, "").trim();
        return value.isEmpty() ? null : Path.of(value);
    }

    /**
     * The names below {@code prefix} whose {@code <prefix>.<name>.<flag>} is true, e.g.
     * {@code namesWhere("nas", "tcp")} for the NAS entries allowed over TCP. Sorted.
     */
    public Set<String> namesWhere(String prefix, String flag) {
        String p = prefix.endsWith(".") ? prefix : prefix + ".";
        Set<String> names = new TreeSet<>();
        for (String name : names(prefix)) {
            if (bool(p + name + "." + flag, false)) {
                names.add(name);
            }
        }
        return names;
    }

    private static String match(String key, String value, String... allowed) {
        for (String a : allowed) {
            if (a.equalsIgnoreCase(value)) {
                return a;
            }
        }
        throw invalid(key, value, words(allowed));
    }

    /** {@code a}, {@code a or b}, {@code a, b or c}. */
    private static String words(String... allowed) {
        if (allowed.length == 1) {
            return allowed[0];
        }
        return String.join(", ", Arrays.copyOf(allowed, allowed.length - 1)) + " or " + allowed[allowed.length - 1];
    }

    private static ConfigException invalid(String key, String value, String expected) {
        return new ConfigException(key + ": expected " + expected + ", got \"" + value + "\"");
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.auth;

import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * A MAC address as a device's user name (MAC authentication, ADR 0083): the notations a NAS client sends as User-Name,
 * how to tell one, and how to write it in a store's notation.
 */
public final class MacAddress {

    /** The notations a store may keep a device's name in ({@code mac.format}). */
    public static final List<String> FORMATS = List.of(
            "aabbccddeeff",
            "AABBCCDDEEFF",
            "aa:bb:cc:dd:ee:ff",
            "AA:BB:CC:DD:EE:FF",
            "aa-bb-cc-dd-ee-ff",
            "AA-BB-CC-DD-EE-FF",
            "aabb.ccdd.eeff");

    /**
     * A name that is a MAC address in any notation, as a regular expression that Java and PostgreSQL ({@code ~}) read
     * alike: 12 hex digits, six pairs split by {@code :} or {@code -}, or three groups of four split by {@code .}.
     */
    public static final String PATTERN =
            "^([0-9a-fA-F]{12}|([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4})$";

    private static final Pattern MAC = Pattern.compile(PATTERN);

    private MacAddress() {}

    /** The 12 hex digits of {@code text}, lower case, if it is a MAC address in any notation; else {@code null}. */
    public static String hex(String text) {
        String t = text == null ? "" : text.strip();
        if (!MAC.matcher(t).matches()) {
            return null;
        }
        return t.replaceAll("[^0-9A-Fa-f]", "").toLowerCase(Locale.ROOT);
    }

    /** Whether {@code text} is a MAC address in any notation. */
    public static boolean is(String text) {
        return hex(text) != null;
    }

    /**
     * {@code text} written in {@code format}, one of {@link #FORMATS}: {@code aa:bb:cc:dd:ee:ff}, {@code AABBCCDDEEFF},
     * …; a name that is no MAC address as it is.
     */
    public static String format(String text, String format) {
        String hex = hex(text);
        if (hex == null) {
            return text;
        }
        String out;
        if (format.contains(".")) {
            out = hex.substring(0, 4) + "." + hex.substring(4, 8) + "." + hex.substring(8);
        } else {
            char sep = format.contains(":") ? ':' : format.contains("-") ? '-' : 0;
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < 12; i += 2) {
                if (i > 0 && sep != 0) {
                    b.append(sep);
                }
                b.append(hex, i, i + 2);
            }
            out = b.toString();
        }
        return Character.isUpperCase(format.charAt(0)) ? out.toUpperCase(Locale.ROOT) : out;
    }
}

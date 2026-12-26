/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.common.management.JsonWriter;
import io.radiusward.radius.codec.AttributeCursor;
import io.radiusward.radius.codec.AttributeText;
import io.radiusward.radius.codec.AttributeValues;
import io.radiusward.radius.codec.VendorFormats;
import io.radiusward.radius.dictionary.AttributeDef;
import io.radiusward.radius.dictionary.Dictionary;
import java.util.List;
import java.util.Locale;
import org.agrona.DirectBuffer;

/**
 * How a trace is written down (ADR 0052): a packet's attributes by name with their secrets hidden, the steps as the
 * JSON a kept trace holds, and what PostgreSQL can keep of a value.
 */
final class TraceText {

    private TraceText() {}

    /** The steps of {@code stages} as the JSON a row keeps. */
    static String stepsJson(List<String[]> stages) {
        JsonWriter steps = new JsonWriter().array("steps");
        for (String[] st : stages) {
            steps.object().field("stage", st[0]).field("text", st[1]).end();
        }
        String json = steps.end().finish();
        return json.substring(json.indexOf('['), json.lastIndexOf(']') + 1);
    }

    /** Characters of one kept value (a request's or reply's attributes, one step), more are cut. */
    static final int MAX_TEXT = 4_096;

    /** Characters of a kept trace's steps together. */
    static final int MAX_STEPS_TEXT = 16_384;

    /** Characters of a kept name (user, station, NAS). */
    static final int MAX_NAME = 256;

    /**
     * {@code text} as PostgreSQL keeps it: a NUL (which no {@code text} or {@code jsonb} value may hold, and which would
     * fail the whole batch of traces) becomes U+FFFD, and more than {@code max} characters are cut, saying how many.
     */
    static String storable(String text, int max) {
        if (text == null) {
            return null;
        }
        String clean = text.indexOf('\0') < 0 ? text : text.replace('\0', '\uFFFD');
        if (clean.length() <= max) {
            return clean;
        }
        return clean.substring(0, max) + "… (" + clean.length() + " characters)";
    }

    /** The attributes between two offsets, by name, secrets hidden. */
    static String attributes(Dictionary dictionary, VendorFormats formats, DirectBuffer buffer, int start, int end) {
        StringBuilder out = new StringBuilder();
        AttributeCursor cursor = new AttributeCursor(formats).wrap(buffer, start, end);
        while (cursor.next()) {
            AttributeDef def = AttributeText.definition(dictionary, cursor);
            String name = AttributeText.name(def, cursor);
            if (!out.isEmpty()) {
                out.append(", ");
            }
            out.append(name).append(" = ");
            if (secret(def, name)) {
                out.append("<").append(cursor.valueLength()).append(" bytes>");
            } else if (def == null) {
                out.append("0x")
                        .append(AttributeValues.hex(cursor.buffer(), cursor.valueOffset(), cursor.valueLength()));
            } else {
                out.append(AttributeText.decode(def, cursor.buffer(), cursor.valueOffset(), cursor.valueLength()));
            }
        }
        return out.toString();
    }

    /**
     * Whether a value stays out of traces, judged by the dictionary name without a vendor's prefix: passwords, keys,
     * everything of CHAP, MS-CHAP and MPPE (the dictionaries name Microsoft's {@code CHAP-Challenge} and {@code
     * CHAP2-Response}: with the challenge, a response is enough to guess the password offline), EAP and
     * Message-Authenticator.
     */
    static boolean secret(AttributeDef def, String name) {
        String n = (def != null ? def.name() : name).toLowerCase(Locale.ROOT);
        return (def != null && def.encrypt() != null)
                || n.contains("password")
                || n.contains("chap")
                || n.contains("mppe")
                || n.equals("eap-message")
                || n.equals("message-authenticator")
                || n.contains("key");
    }
}

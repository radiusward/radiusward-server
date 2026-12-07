/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import io.radiusward.radius.codec.AttributeCursor;
import io.radiusward.radius.codec.AttributeText;
import io.radiusward.radius.codec.AttributeValues;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.codec.VendorFormats;
import io.radiusward.radius.codec.attributes.AccountingAttributeExtractor;
import io.radiusward.radius.codec.attributes.AccountingFields;
import io.radiusward.radius.dictionary.AttributeDef;
import io.radiusward.radius.dictionary.Dictionary;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * Decodes the attribute section of an exported event with the dictionaries in use (ADR 0018):
 *
 * <ul>
 *   <li>{@link #common} — the values sinks keep in typed columns;
 *   <li>{@link #json} — the canonical JSON every sink uses for the remaining attributes. Every attribute maps to
 *       an <b>array</b> (repeated attributes keep all values in order; JSON objects cannot hold duplicate keys),
 *       integers with a dictionary name use it, IPv4 addresses are dotted quads, printable strings are strings,
 *       everything else is {@code {"base64": "..."}}; attributes missing from the dictionary are named
 *       {@code Attr-<type>} or {@code Vendor-<id>-Attr-<type>}. Strings never contain U+0000.
 * </ul>
 *
 * <p>Not thread-safe; one instance per sink thread.
 */
public final class Attributes {

    /** Version of the {@link #json} format, stored by sinks next to the JSON. */
    public static final int JSON_FORMAT = 1;

    /** Names of the attributes {@link #common} covers; sinks usually leave them out of the JSON. */
    public static final Set<String> COMMON_NAMES = Set.of(
            "Acct-Status-Type",
            "Acct-Session-Id",
            "Acct-Multi-Session-Id",
            "Acct-Session-Time",
            "Acct-Input-Octets",
            "Acct-Output-Octets",
            "Acct-Input-Gigawords",
            "Acct-Output-Gigawords",
            "Event-Timestamp",
            "User-Name",
            "Framed-IP-Address",
            "NAS-IP-Address",
            "NAS-Identifier",
            "Calling-Station-Id",
            "Called-Station-Id",
            "Acct-Terminate-Cause");

    /**
     * Values kept in typed columns; {@code null} when the attribute is absent.
     *
     * @param acctMultiSessionId links the sessions of one client across access points or links (roaming, multilink)
     */
    public record Common(
            String userName,
            String framedIp,
            String nasIp,
            String nasIdentifier,
            String callingStationId,
            String calledStationId,
            Integer terminateCause,
            String acctMultiSessionId) {

        static final Common NONE = new Common(null, null, null, null, null, null, null, null);
    }

    private final Dictionary dictionary;
    private final VendorFormats formats;
    private final AttributeCursor cursor;
    private final AccountingAttributeExtractor extractor;
    private final AccountingFields fields = new AccountingFields();
    private final RadiusPacket packet = new RadiusPacket();
    private final UnsafeBuffer packetBuffer = new UnsafeBuffer(new byte[RadiusPacket.MAX_LENGTH]);
    private final UnsafeBuffer raw = new UnsafeBuffer(new byte[0]);

    public Attributes(Dictionary dictionary) {
        this.dictionary = dictionary;
        this.formats = VendorFormats.from(dictionary);
        this.cursor = new AttributeCursor(formats);
        this.extractor = new AccountingAttributeExtractor(formats);
    }

    public Common common(byte[] attributes) {
        if (!extract(attributes)) {
            return Common.NONE;
        }
        return new Common(
                string(AccountingFields.USER_NAME, fields.userNameOffset(), fields.userNameLength()),
                fields.has(AccountingFields.FRAMED_IP_ADDRESS)
                        ? AttributeValues.ipv4String(fields.framedIpAddress())
                        : null,
                fields.has(AccountingFields.NAS_IP_ADDRESS) ? AttributeValues.ipv4String(fields.nasIpAddress()) : null,
                string(AccountingFields.NAS_IDENTIFIER, fields.nasIdentifierOffset(), fields.nasIdentifierLength()),
                string(
                        AccountingFields.CALLING_STATION_ID,
                        fields.callingStationIdOffset(),
                        fields.callingStationIdLength()),
                string(
                        AccountingFields.CALLED_STATION_ID,
                        fields.calledStationIdOffset(),
                        fields.calledStationIdLength()),
                fields.has(AccountingFields.TERMINATE_CAUSE) ? (int) fields.terminateCause() : null,
                string(
                        AccountingFields.MULTI_SESSION_ID,
                        fields.multiSessionIdOffset(),
                        fields.multiSessionIdLength()));
    }

    /** The common attributes of {@code attributes} into {@link #fields}; {@code false} if there are none to read. */
    private boolean extract(byte[] attributes) {
        if (attributes == null || attributes.length == 0) {
            return false;
        }
        int length = RadiusPacket.HEADER_LENGTH + attributes.length;
        if (length > RadiusPacket.MAX_LENGTH) {
            return false;
        }
        packetBuffer.putByte(RadiusPacket.CODE_OFFSET, (byte) 4);
        packetBuffer.putByte(RadiusPacket.IDENTIFIER_OFFSET, (byte) 0);
        packetBuffer.putShort(RadiusPacket.LENGTH_OFFSET, (short) length, java.nio.ByteOrder.BIG_ENDIAN);
        packetBuffer.putBytes(RadiusPacket.HEADER_LENGTH, attributes);
        if (packet.wrap(packetBuffer, 0, length) != io.radiusward.radius.codec.DecodeStatus.OK) {
            return false;
        }
        extractor.extract(packet, fields);
        return true;
    }

    private String string(int field, int offset, int length) {
        if (!fields.has(field)) {
            return null;
        }
        String s = AttributeValues.string(fields.buffer(), offset, length);
        return s.indexOf('\0') >= 0 ? s.replace("\0", "") : s;
    }

    /**
     * Where the {@link Common} values sit in a raw attribute section, without making strings (ADR 0071): a sink that
     * writes bytes copies the text values straight from the section. The same values as {@link #common}: a text value
     * read from its bytes as UTF-8 with U+0000 removed is the string {@code common} returns.
     *
     * @return one instance, reused: valid until the next call
     */
    public Fields fields(byte[] attributes) {
        Fields f = view;
        if (!extract(attributes)) {
            f.clear();
            return f;
        }
        f.set(Fields.USER_NAME, AccountingFields.USER_NAME, fields.userNameOffset(), fields.userNameLength());
        f.set(
                Fields.NAS_IDENTIFIER,
                AccountingFields.NAS_IDENTIFIER,
                fields.nasIdentifierOffset(),
                fields.nasIdentifierLength());
        f.set(
                Fields.CALLING_STATION_ID,
                AccountingFields.CALLING_STATION_ID,
                fields.callingStationIdOffset(),
                fields.callingStationIdLength());
        f.set(
                Fields.CALLED_STATION_ID,
                AccountingFields.CALLED_STATION_ID,
                fields.calledStationIdOffset(),
                fields.calledStationIdLength());
        f.set(
                Fields.MULTI_SESSION_ID,
                AccountingFields.MULTI_SESSION_ID,
                fields.multiSessionIdOffset(),
                fields.multiSessionIdLength());
        f.framedIp = fields.has(AccountingFields.FRAMED_IP_ADDRESS) ? fields.framedIpAddress() : -1;
        f.nasIp = fields.has(AccountingFields.NAS_IP_ADDRESS) ? fields.nasIpAddress() : -1;
        f.hasTerminateCause = fields.has(AccountingFields.TERMINATE_CAUSE);
        f.terminateCause = f.hasTerminateCause ? (int) fields.terminateCause() : 0;
        return f;
    }

    private final Fields view = new Fields();

    /** The {@link Common} values of one attribute section as positions and numbers; see {@link #fields}. */
    public final class Fields {
        public static final int USER_NAME = 0;
        public static final int NAS_IDENTIFIER = 1;
        public static final int CALLING_STATION_ID = 2;
        public static final int CALLED_STATION_ID = 3;
        public static final int MULTI_SESSION_ID = 4;

        private final int[] offset = new int[5];
        private final int[] length = new int[5];
        private long framedIp = -1;
        private long nasIp = -1;
        private boolean hasTerminateCause;
        private int terminateCause;

        private Fields() {
            clear();
        }

        private void clear() {
            java.util.Arrays.fill(offset, -1);
            java.util.Arrays.fill(length, 0);
            framedIp = -1;
            nasIp = -1;
            hasTerminateCause = false;
            terminateCause = 0;
        }

        private void set(int text, int field, int packetOffset, int valueLength) {
            boolean present = fields.has(field);
            offset[text] = present ? packetOffset - RadiusPacket.HEADER_LENGTH : -1;
            length[text] = present ? valueLength : 0;
        }

        /** Where the value of {@code text} ({@link #USER_NAME}, …) starts in the section; -1 when absent. */
        public int offset(int text) {
            return offset[text];
        }

        /** Its length in bytes; 0 when absent. */
        public int length(int text) {
            return length[text];
        }

        /** Framed-IP-Address as an unsigned 32-bit number; -1 when absent. */
        public long framedIp() {
            return framedIp;
        }

        /** NAS-IP-Address as an unsigned 32-bit number; -1 when absent. */
        public long nasIp() {
            return nasIp;
        }

        public boolean hasTerminateCause() {
            return hasTerminateCause;
        }

        /** Acct-Terminate-Cause, as {@link Common#terminateCause} has it; only meaningful when present. */
        public int terminateCause() {
            return terminateCause;
        }
    }

    /** Canonical JSON of all attributes except {@code exclude} (by dictionary name); {@code null} if none remain. */
    public String json(byte[] attributes, Set<String> exclude) {
        if (attributes == null || attributes.length == 0) {
            return null;
        }
        raw.wrap(attributes);
        cursor.wrap(raw, 0, attributes.length);
        Map<String, List<String>> values = new LinkedHashMap<>();
        while (cursor.next()) {
            AttributeDef def = AttributeText.definition(dictionary, cursor);
            String name = AttributeText.name(def, cursor);
            if (exclude.contains(name)) {
                continue;
            }
            values.computeIfAbsent(name, k -> new java.util.ArrayList<>())
                    .add(value(def, cursor.valueOffset(), cursor.valueLength()));
        }
        if (values.isEmpty()) {
            return null;
        }
        StringBuilder out = new StringBuilder(64 + attributes.length * 2);
        out.append('{');
        boolean first = true;
        for (Map.Entry<String, List<String>> e : values.entrySet()) {
            if (!first) {
                out.append(',');
            }
            first = false;
            quote(out, e.getKey());
            out.append(":[");
            for (int i = 0; i < e.getValue().size(); i++) {
                if (i > 0) {
                    out.append(',');
                }
                out.append(e.getValue().get(i));
            }
            out.append(']');
        }
        return out.append('}').toString();
    }

    /** One value as a JSON fragment. */
    private String value(AttributeDef def, int offset, int length) {
        if (def != null) {
            switch (def.type()) {
                case UINT8, UINT16, UINT32, BOOL, DATE, TIME_DELTA -> {
                    long v = switch (length) {
                        case 1 -> AttributeValues.uint8(raw, offset, length);
                        case 2 -> AttributeValues.uint16(raw, offset, length);
                        case 4 -> AttributeValues.uint32(raw, offset, length);
                        default -> AttributeValues.INVALID;
                    };
                    if (v != AttributeValues.INVALID) {
                        String name = def.valueName(v);
                        return name != null ? quoted(name) : Long.toString(v);
                    }
                }
                case UINT64 -> {
                    if (length == 8) {
                        return Long.toUnsignedString(AttributeValues.uint64(raw, offset, length));
                    }
                }
                case IPV4_ADDR -> {
                    long v = AttributeValues.ipv4(raw, offset, length);
                    if (v != AttributeValues.INVALID) {
                        return quoted(AttributeValues.ipv4String(v));
                    }
                }
                case STRING -> {
                    if (printable(offset, length)) {
                        return quoted(AttributeValues.string(raw, offset, length));
                    }
                }
                default -> {}
            }
        }
        byte[] bytes = new byte[length];
        raw.getBytes(offset, bytes);
        return "{\"base64\":\"" + Base64.getEncoder().encodeToString(bytes) + "\"}";
    }

    private boolean printable(int offset, int length) {
        for (int i = 0; i < length; i++) {
            int b = raw.getByte(offset + i) & 0xFF;
            if (b < 0x20 || b == 0x7F) {
                return false;
            }
        }
        return true;
    }

    private static String quoted(String s) {
        StringBuilder out = new StringBuilder(s.length() + 2);
        quote(out, s);
        return out.toString();
    }

    private static void quote(StringBuilder out, String s) {
        Json.quote(out, s);
    }
}

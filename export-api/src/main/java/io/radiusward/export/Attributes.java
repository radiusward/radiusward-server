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
import java.util.Arrays;
import java.util.Base64;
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
        f.set(Fields.NAS_PORT_ID, AccountingFields.NAS_PORT_ID, fields.nasPortIdOffset(), fields.nasPortIdLength());
        f.set(
                Fields.FRAMED_IPV6_PREFIX,
                AccountingFields.FRAMED_IPV6_PREFIX,
                fields.framedIpv6PrefixOffset(),
                fields.framedIpv6PrefixLength());
        f.set(
                Fields.DELEGATED_IPV6_PREFIX,
                AccountingFields.DELEGATED_IPV6_PREFIX,
                fields.delegatedIpv6PrefixOffset(),
                fields.delegatedIpv6PrefixLength());
        f.nasPortType = fields.has(AccountingFields.NAS_PORT_TYPE) ? fields.nasPortType() : -1;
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
        /** NAS-Port-Id: the switch port or line. */
        public static final int NAS_PORT_ID = 5;
        /** Framed-IPv6-Prefix, its raw value (RFC 3162: reserved, prefix length, prefix bytes). */
        public static final int FRAMED_IPV6_PREFIX = 6;
        /** Delegated-IPv6-Prefix, its raw value, as {@link #FRAMED_IPV6_PREFIX}. */
        public static final int DELEGATED_IPV6_PREFIX = 7;

        private final int[] offset = new int[8];
        private final int[] length = new int[8];
        private long nasPortType = -1;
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
            nasPortType = -1;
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

        /** NAS-Port-Type as its number (Wireless-802.11 19, Ethernet 15, Virtual 5, …); -1 when absent. */
        public long nasPortType() {
            return nasPortType;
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
        return writeJson(attributes, exclude, jsonText.reset()) ? jsonText.toString() : null;
    }

    private final JsonBytes jsonText = new JsonBytes();

    /**
     * The {@link #json} of {@code attributes} as UTF-8 bytes appended to {@code out}, the same bytes, without a string
     * on the way (ADR 0071 X4): names come from a cache, values are written straight from the raw bytes, and repeated
     * attributes are grouped through a reused index instead of a map of lists. Returns {@code false} and writes
     * nothing when no attribute remains.
     */
    public boolean writeJson(byte[] attributes, Set<String> exclude, JsonBytes out) {
        if (attributes == null || attributes.length == 0) {
            return false;
        }
        raw.wrap(attributes);
        cursor.wrap(raw, 0, attributes.length);
        int n = 0;
        while (cursor.next()) {
            AttributeDef def = AttributeText.definition(dictionary, cursor);
            Name name = name(def, cursor.vendorId(), cursor.type());
            if (exclude.contains(name.text)) {
                continue;
            }
            if (n == names.length) {
                names = Arrays.copyOf(names, n * 2);
                defs = Arrays.copyOf(defs, n * 2);
                offsets = Arrays.copyOf(offsets, n * 2);
                lengths = Arrays.copyOf(lengths, n * 2);
            }
            names[n] = name;
            defs[n] = def;
            offsets[n] = cursor.valueOffset();
            lengths[n] = cursor.valueLength();
            n++;
        }
        if (n == 0) {
            return false;
        }
        out.put('{');
        boolean first = true;
        for (int i = 0; i < n; i++) {
            Name key = names[i];
            if (key == null) {
                continue; // written with the first attribute of its name
            }
            if (!first) {
                out.put(',');
            }
            first = false;
            out.put(key.quoted);
            out.put(':');
            out.put('[');
            for (int j = i; j < n; j++) {
                if (names[j] == key) { // names are interned: the same text is the same Name
                    if (j > i) {
                        out.put(',');
                        names[j] = null;
                    }
                    value(defs[j], offsets[j], lengths[j], out);
                }
            }
            out.put(']');
        }
        out.put('}');
        Arrays.fill(names, 0, n, null);
        Arrays.fill(defs, 0, n, null);
        return true;
    }

    /** An attribute's JSON name: its text (for {@code exclude}) and itself quoted as UTF-8. */
    private static final class Name {
        final String text;
        final byte[] quoted;

        Name(String text) {
            this.text = text;
            JsonBytes b = new JsonBytes();
            b.quoted(text);
            this.quoted = b.toByteArray();
        }
    }

    /** Unknown attributes' names cached at most this many; more (a peer sending junk) are made each time. */
    private static final int MAX_UNKNOWN_NAMES = 4096;

    private final java.util.IdentityHashMap<AttributeDef, Name> defNames = new java.util.IdentityHashMap<>();
    private final org.agrona.collections.Long2ObjectHashMap<Name> unknownNames =
            new org.agrona.collections.Long2ObjectHashMap<>();
    private final java.util.HashMap<String, Name> namesByText = new java.util.HashMap<>();
    private Name[] names = new Name[64];
    private AttributeDef[] defs = new AttributeDef[64];
    private int[] offsets = new int[64];
    private int[] lengths = new int[64];

    /** The attribute's name, one {@link Name} per text: {@link AttributeText#name}, cached. */
    private Name name(AttributeDef def, int vendorId, int type) {
        if (def != null) {
            Name name = defNames.get(def);
            if (name == null) {
                name = intern(AttributeText.name(def, cursor));
                defNames.put(def, name);
            }
            return name;
        }
        long key = ((long) vendorId << 8) | type;
        Name name = unknownNames.get(key);
        if (name == null) {
            name = intern(AttributeText.name(null, cursor));
            if (unknownNames.size() < MAX_UNKNOWN_NAMES) {
                unknownNames.put(key, name);
            }
        }
        return name;
    }

    private Name intern(String text) {
        Name name = namesByText.get(text);
        if (name == null) {
            name = new Name(text);
            if (namesByText.size() < MAX_UNKNOWN_NAMES * 2) {
                namesByText.put(text, name);
            }
        }
        return name;
    }

    /** One value as JSON: a dictionary value name or number, a dotted quad, a string, else {@code {"base64": ...}}. */
    private void value(AttributeDef def, int offset, int length, JsonBytes out) {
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
                        if (name != null) {
                            out.quoted(name);
                        } else {
                            out.number(v);
                        }
                        return;
                    }
                }
                case UINT64 -> {
                    if (length == 8) {
                        out.unsigned(AttributeValues.uint64(raw, offset, length));
                        return;
                    }
                }
                case IPV4_ADDR -> {
                    long v = AttributeValues.ipv4(raw, offset, length);
                    if (v != AttributeValues.INVALID) {
                        out.put('"');
                        out.number((v >> 24) & 0xFF);
                        out.put('.');
                        out.number((v >> 16) & 0xFF);
                        out.put('.');
                        out.number((v >> 8) & 0xFF);
                        out.put('.');
                        out.number(v & 0xFF);
                        out.put('"');
                        return;
                    }
                }
                case STRING -> {
                    if (printable(offset, length)) {
                        if (wellFormedUtf8(offset, length)) {
                            quotedBytes(offset, length, out); // the bytes the decoded string would encode to
                        } else {
                            out.quoted(AttributeValues.string(raw, offset, length)); // U+FFFD where malformed
                        }
                        return;
                    }
                }
                default -> {}
            }
        }
        out.ascii("{\"base64\":\"");
        base64(offset, length, out);
        out.ascii("\"}");
    }

    /**
     * Printable UTF-8 as a JSON string: only quotes and backslashes need escaping, since printable means no byte below
     * 0x20 (and the JSON escapes of control characters are of those).
     */
    private void quotedBytes(int offset, int length, JsonBytes out) {
        out.put('"');
        for (int i = 0; i < length; i++) {
            byte b = raw.getByte(offset + i);
            if (b == '"' || b == '\\') {
                out.put('\\');
            }
            out.put(b);
        }
        out.put('"');
    }

    /** Whether the bytes are well-formed UTF-8 (RFC 3629, as the JDK decodes: no overlong forms, surrogates, nor above U+10FFFF). */
    private boolean wellFormedUtf8(int offset, int length) {
        int end = offset + length;
        int i = offset;
        while (i < end) {
            int b0 = raw.getByte(i) & 0xFF;
            if (b0 < 0x80) {
                i++;
                continue;
            }
            int n;
            if (b0 >= 0xC2 && b0 <= 0xDF) {
                n = 2;
            } else if (b0 >= 0xE0 && b0 <= 0xEF) {
                n = 3;
            } else if (b0 >= 0xF0 && b0 <= 0xF4) {
                n = 4;
            } else {
                return false;
            }
            if (i + n > end) {
                return false;
            }
            int b1 = raw.getByte(i + 1) & 0xFF;
            boolean second = switch (b0) {
                case 0xE0 -> b1 >= 0xA0 && b1 <= 0xBF;
                case 0xED -> b1 >= 0x80 && b1 <= 0x9F;
                case 0xF0 -> b1 >= 0x90 && b1 <= 0xBF;
                case 0xF4 -> b1 >= 0x80 && b1 <= 0x8F;
                default -> (b1 & 0xC0) == 0x80;
            };
            if (!second) {
                return false;
            }
            for (int k = 2; k < n; k++) {
                if ((raw.getByte(i + k) & 0xC0) != 0x80) {
                    return false;
                }
            }
            i += n;
        }
        return true;
    }

    private static final byte[] BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
            .getBytes(java.nio.charset.StandardCharsets.US_ASCII);

    /** Base64 with padding (RFC 4648 §4), as {@link Base64#getEncoder()} writes it. */
    private void base64(int offset, int length, JsonBytes out) {
        int i = 0;
        for (; i + 3 <= length; i += 3) {
            int v = (raw.getByte(offset + i) & 0xFF) << 16
                    | (raw.getByte(offset + i + 1) & 0xFF) << 8
                    | (raw.getByte(offset + i + 2) & 0xFF);
            out.put(BASE64[v >>> 18]);
            out.put(BASE64[(v >>> 12) & 0x3F]);
            out.put(BASE64[(v >>> 6) & 0x3F]);
            out.put(BASE64[v & 0x3F]);
        }
        int rest = length - i;
        if (rest == 1) {
            int v = (raw.getByte(offset + i) & 0xFF) << 16;
            out.put(BASE64[v >>> 18]);
            out.put(BASE64[(v >>> 12) & 0x3F]);
            out.put('=');
            out.put('=');
        } else if (rest == 2) {
            int v = (raw.getByte(offset + i) & 0xFF) << 16 | (raw.getByte(offset + i + 1) & 0xFF) << 8;
            out.put(BASE64[v >>> 18]);
            out.put(BASE64[(v >>> 12) & 0x3F]);
            out.put(BASE64[(v >>> 6) & 0x3F]);
            out.put('=');
        }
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
}

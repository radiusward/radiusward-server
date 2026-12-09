/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.eap;

import java.util.Arrays;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SSLException;

/**
 * What the TLS-based EAP methods (EAP-TLS, PEAP, TTLS, TEAP) share on both sides: the flags of RFC 5216 framing and
 * the MSK from the TLS exporter. The server's tunnel and the peer ({@link EapTlsPeer}) both take them from here, so the
 * two cannot drift apart.
 */
public final class EapTlsFormat {

    /** The four-byte total length follows the flags (first fragment of several). */
    public static final int FLAG_LENGTH = 0x80;
    /** More fragments follow. */
    public static final int FLAG_MORE = 0x40;
    /** The server's first request. */
    public static final int FLAG_START = 0x20;
    /** TEAP: the Start carries Outer TLVs, their length before the TLS data. */
    public static final int FLAG_OUTER_TLVS = 0x10;

    /** TLS 1.3, whose key material is exported with the EAP type as context instead of a label. */
    public static final String TLS13 = "TLSv1.3";

    private EapTlsFormat() {}

    /** The TLS 1.2 exporter label of {@code type}: TTLS's own (RFC 5281), RFC 5216's for the others. */
    public static String tls12Label(int type) {
        return type == EapPacket.TYPE_TTLS ? "ttls keying material" : "client EAP encryption";
    }

    /**
     * The MSK, 64 bytes: RFC 5216 / RFC 5281 under TLS 1.2 (the method's label, no context), RFC 9190 / RFC 9427 under
     * TLS 1.3 (the EAP type as context). TEAP derives its MSK otherwise (RFC 7170 §5.4).
     */
    public static byte[] msk(ExtendedSSLSession session, int type) throws SSLException {
        byte[] material = session.getProtocol().equals(TLS13)
                ? session.exportKeyingMaterialData("EXPORTER_EAP_TLS_Key_Material", new byte[] {(byte) type}, 128)
                : session.exportKeyingMaterialData(tls12Label(type), null, 128);
        return Arrays.copyOf(material, 64);
    }
}

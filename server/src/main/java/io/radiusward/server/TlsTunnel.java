/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.eap.EapTlsFormat;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.Arrays;
import javax.net.ssl.ExtendedSSLSession;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The TLS part shared by EAP-TLS, PEAP and TTLS (ADR 0028, 0029): the JDK's {@link SSLEngine} in the RFC 5216 framing
 * — fragments with the L and M flags, the peer's acknowledgements, reassembly up to a limit — and the keys from the
 * TLS exporter. What happens once the handshake is done is up to the method: {@link #onFinished}, {@link #onAck},
 * {@link #onData}.
 */
abstract class TlsTunnel implements EapMethod {

    private static final Logger LOG = LogManager.getLogger(TlsTunnel.class);

    static final int FLAG_LENGTH = EapTlsFormat.FLAG_LENGTH;
    static final int FLAG_MORE = EapTlsFormat.FLAG_MORE;
    static final int FLAG_START = EapTlsFormat.FLAG_START;
    /** PEAP, TTLS and TEAP carry their version in the low three flag bits; EAP-TLS keeps them reserved. */
    static final int VERSION_BITS = 0x07;
    /** TEAP (RFC 7170 §4.1): an Outer TLV Length field follows, and Outer TLVs follow the TLS data. */
    static final int FLAG_OUTER_TLVS = EapTlsFormat.FLAG_OUTER_TLVS;

    final EapTlsConfig config;
    private SSLEngine engine;
    private final ByteArrayOutputStream incoming = new ByteArrayOutputStream();
    private byte[] outgoing;
    private int sent;
    private boolean finished;
    /**
     * A success held back until the peer has the session ticket sent with it: TLS 1.3 sends tickets after the handshake,
     * and an EAP-Success carries no TLS data, so a peer told of success at once could never resume.
     */
    private Step afterTicket;

    private byte[] msk;
    private byte[] retryData; // a message whose inner check could not be answered: only its retransmission may come
    private long startedAt; // wall clock: a session created before it was resumed (ADR 0035)
    /** The trace of the round running (ADR 0052); {@code null} when it is not traced. */
    private Tracer.Trace trace;

    private static final String INNER = "radiusward.inner";

    TlsTunnel(EapTlsConfig config) {
        this.config = config;
    }

    /** Whether the peer must present a certificate (EAP-TLS), or the tunnel authenticates only the server. */
    abstract boolean clientCertificate();

    /**
     * The method version the server offers in its Start (0 for PEAPv0 and TTLSv0), {@code -1} for a method without a
     * version field (EAP-TLS). A peer may answer with that version or a lower one, never a higher one.
     */
    int version() {
        return -1;
    }

    /**
     * The handshake just completed. Returns application data to send right away (e.g. TLS 1.3's commitment message or
     * the first inner request), or {@code null} to wait for the peer's acknowledgement of the last flight.
     */
    abstract byte[] onFinished(boolean tls13);

    /** The peer acknowledged our last message after the handshake. */
    abstract Step onAck(Credentials credentials);

    /**
     * The handshake resumed an earlier session (ADR 0035): application data to send at once instead of
     * {@link #onFinished}'s, e.g. PEAP's Result TLV for the user remembered with the session; {@code null}: as after a
     * full handshake.
     */
    byte[] onResumed() {
        return null;
    }

    /** Whether a resumed handshake is already the success (TTLS skips its inner phase on resumption). */
    boolean succeedsOnResumption() {
        return false;
    }

    /** Application data from the peer, decrypted. */
    abstract Step onData(byte[] data, Credentials credentials);

    /**
     * The peer retransmitted the message whose inner check was {@link Step#UNAVAILABLE}: repeat that check (its TLS
     * records cannot be decrypted twice).
     */
    Step onRetry(Credentials credentials) {
        Step again = checkAgain(credentials);
        return again != null ? again : Step.FAILED;
    }

    /** An inner check that could not be made, to make again on the retransmission; {@code null}: none waits. */
    private java.util.function.Function<Credentials, Step> waiting;

    /**
     * An inner credential checked: when its store could not answer ({@link AccessHandler#DROP}), {@code again} is kept
     * for the NAS's retransmission ({@link #onRetry}) and the request is left unanswered; otherwise {@code decide}
     * says what the method does with the answer.
     */
    final Step afterCheck(
            Inner checked,
            java.util.function.Function<Credentials, Step> again,
            java.util.function.Function<Inner, Step> decide) {
        if (checked.code() == AccessHandler.DROP) {
            waiting = again;
            return Step.STORE_UNAVAILABLE;
        }
        waiting = null;
        return decide.apply(checked);
    }

    /** The check {@link #afterCheck} kept, made again; {@code null} when none waits. */
    final Step checkAgain(Credentials credentials) {
        return waiting == null ? null : waiting.apply(credentials);
    }

    final byte[] msk() {
        return msk;
    }

    /** Whether this handshake resumed a session of an earlier conversation. */
    final boolean resumed() {
        return finished && engine.getSession().getCreationTime() < startedAt;
    }

    /** The inner user authenticated in the session's first conversation, if it was a tunnel's and succeeded. */
    final String remembered() {
        return engine.getSession().getValue(INNER) instanceof String s ? s : null;
    }

    /** Remembers the inner user with the TLS session, for a resumption to skip the inner method. */
    final void remember(String inner) {
        if (inner != null && resumable) {
            engine.getSession().putValue(INNER, inner);
        }
    }

    private boolean resumable = true;

    /**
     * The inner user is checked elsewhere each time (a home server, ADR 0044): the session is not remembered for
     * fast reconnect, so a resumed tunnel runs the inner method again.
     */
    final void notResumable() {
        resumable = false;
    }

    /** A failed conversation's session is not resumed. */
    private Step settled(Step step) {
        if (step == Step.FAILED && engine != null) {
            engine.getSession().invalidate();
        }
        return step;
    }

    /** Set with a failed step; the authentication log's reason. */
    String failedBecause;

    @Override
    public String failureReason() {
        return failedBecause;
    }

    /** The negotiated cipher suite (TEAP's key hierarchy follows its hash). */
    final String cipherSuite() {
        return engine.getSession().getCipherSuite();
    }

    /** More keying material from the tunnel (TTLS's implicit challenge), without context. */
    final byte[] export(String label, int length) throws SSLException {
        return ((ExtendedSSLSession) engine.getSession()).exportKeyingMaterialData(label, null, length);
    }

    @Override
    public void trace(Tracer.Trace trace) {
        this.trace = trace;
    }

    @Override
    public Step start(int identifier, Credentials credentials) {
        startedAt = System.currentTimeMillis();
        engine = config.context().current().createSSLEngine();
        engine.setUseClientMode(false);
        engine.setNeedClientAuth(clientCertificate());
        engine.setEnabledProtocols(config.versions().toArray(String[]::new));
        try {
            engine.beginHandshake();
        } catch (SSLException e) {
            if (trace != null) {
                trace.because("TLS could not begin: " + e.getMessage());
            }
            return Step.FAILED;
        }
        return Step.next(startMessage());
    }

    /** The Start message's type data: the S flag and the method's version; TEAP adds its Outer TLVs. */
    byte[] startMessage() {
        return new byte[] {(byte) (FLAG_START | Math.max(0, version()))};
    }

    /** Outer TLVs of a peer's message (TEAP only; RFC 7170 §4.1); ignored by the other methods. */
    void onOuterTlvs(byte[] tlvs) {}

    /** The flags byte of a message to the peer: its own flags and the method's version. */
    private byte flags(int bits) {
        return (byte) (bits | Math.max(0, version()));
    }

    @Override
    public final Step process(int identifier, byte[] data, Credentials credentials) {
        if (data.length < 1) {
            return Step.FAILED;
        }
        if (retryData != null) {
            if (!Arrays.equals(data, retryData)) {
                return Step.FAILED;
            }
            Step step = onRetry(credentials);
            if (!step.unavailable()) {
                retryData = null;
            }
            return settled(step);
        }
        int flags = data[0] & 0xFF;
        if (version() >= 0 && (flags & VERSION_BITS) > version()) {
            return Step.FAILED; // a peer claiming a version above the offered one (a PEAPv1-only peer, say)
        }
        int offset = 1;
        if ((flags & FLAG_LENGTH) != 0) {
            if (data.length < 5) {
                return Step.FAILED;
            }
            long total =
                    ((data[1] & 0xFFL) << 24) | ((data[2] & 0xFF) << 16) | ((data[3] & 0xFF) << 8) | (data[4] & 0xFF);
            if (total > config.maxMessage()) {
                return Step.FAILED;
            }
            offset = 5;
        }
        int end = data.length;
        if ((flags & FLAG_OUTER_TLVS) != 0 && version() >= 1) {
            if (data.length < offset + 4) {
                return Step.FAILED;
            }
            int outer = ((data[offset] & 0xFF) << 24)
                    | ((data[offset + 1] & 0xFF) << 16)
                    | ((data[offset + 2] & 0xFF) << 8)
                    | (data[offset + 3] & 0xFF);
            offset += 4;
            if (outer < 0 || outer > data.length - offset) {
                return Step.FAILED;
            }
            end = data.length - outer;
            onOuterTlvs(Arrays.copyOfRange(data, end, data.length));
        }
        int payload = end - offset;
        if (outgoing != null) {
            if (sent < outgoing.length) {
                return payload == 0 ? nextFragment() : Step.FAILED; // the peer acknowledges our fragments
            }
            outgoing = null; // our last message is through; what comes now answers it
            if (finished && payload == 0) {
                if (afterTicket != null) { // the peer has the ticket: the success held back for it
                    Step success = afterTicket;
                    afterTicket = null;
                    return success;
                }
                return settled(onAck(credentials));
            }
        }
        if (incoming.size() + payload > config.maxMessage()) {
            return Step.FAILED;
        }
        incoming.write(data, offset, payload);
        if ((flags & FLAG_MORE) != 0) {
            return Step.next(new byte[] {flags(0)}); // acknowledge, wait for the rest
        }
        byte[] message = incoming.toByteArray();
        incoming.reset();
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream application = new ByteArrayOutputStream();
        boolean wasFinished = finished;
        boolean peerSpokeLast = false;
        try {
            drive(message, out, application);
            if (!wasFinished && finished) {
                boolean tls13 = engine.getSession().getProtocol().equals(EapTlsFormat.TLS13);
                boolean resumed = resumed();
                if (trace != null) {
                    traceHandshake(trace, resumed);
                }
                if (resumed) {
                    config.context().resumed();
                    if (succeedsOnResumption()) {
                        return successAfter(Step.succeeded(msk), out); // TTLS's fast reconnect, a ticket first
                    }
                }
                byte[] first = resumed ? onResumed() : null;
                if (first == null) {
                    first = onFinished(tls13);
                }
                if (first != null) {
                    wrapApplication(first, out);
                } else if (!tls13 && out.size() == 0) {
                    peerSpokeLast = true; // a resumed TLS 1.2 handshake ends with the client's Finished
                }
            }
        } catch (SSLException e) {
            LOG.debug("EAP TLS failed: {}", e.getMessage());
            failedBecause = TlsFailure.of(e);
            if (trace != null) { // the JDK's words: the alert, or why the client's certificate was refused
                trace.because("TLS handshake failed: " + e.getMessage()
                        + (e.getCause() != null
                                        && e.getCause().getMessage() != null
                                        && !e.getMessage().contains(e.getCause().getMessage())
                                ? " (" + e.getCause().getMessage() + ")"
                                : ""));
            }
            return Step.FAILED;
        }
        if (finished && application.size() > 0) { // also data sent together with the client's Finished (TLS 1.3)
            Step step = settled(onData(application.toByteArray(), credentials));
            if (step.unavailable()) {
                retryData = data.clone();
                return step;
            }
            if (out.size() == 0) {
                return step;
            }
            if (step.done()) {
                return successAfter(step, out); // e.g. TTLS with PAP: the inner method done with the client's Finished
            }
            // handshake records (e.g. a session ticket) and the method's answer go out together
            out.writeBytes(outgoing);
        }
        if (peerSpokeLast) {
            return settled(onAck(credentials)); // as if the client had acknowledged our Finished
        }
        if (out.size() == 0 && finished) {
            return Step.next(new byte[] {flags(0)}); // nothing to say after the handshake: the client's turn
        }
        return send(out.toByteArray());
    }

    /**
     * {@code step} as it is, unless it is a success and {@code out} holds TLS records the handshake produced after it
     * ended (TLS 1.3's session tickets): then those go to the peer first and the success follows its acknowledgement,
     * so the peer can resume the session later (ADR 0035). A failure drops them, as it ends the session.
     */
    private Step successAfter(Step step, ByteArrayOutputStream out) {
        if (!step.success() || out.size() == 0) {
            return step;
        }
        afterTicket = step;
        return send(out.toByteArray());
    }

    /** Sends TLS records (already wrapped). */
    final Step send(byte[] records) {
        if (records.length == 0) {
            return Step.FAILED; // nothing to say and not done: the peer is not following the protocol
        }
        outgoing = records;
        sent = 0;
        return nextFragment();
    }

    /** Encrypts {@code plain} as application data and sends it. */
    /**
     * The tunnel's answer to an inner EAP step that is not finished, or {@code null} when it is (the method decides
     * success itself): a wait for the NAS's retransmission when the inner method could not check now, else the inner
     * request wrapped as this method carries it (an AVP for TTLS, a TLV for TEAP).
     */
    final Step unfinishedInner(Step inner, java.util.function.UnaryOperator<byte[]> wrap) {
        if (inner.unavailable()) {
            return Step.STORE_UNAVAILABLE;
        }
        if (!inner.done()) {
            return sendApplication(wrap.apply(inner.request()));
        }
        return null;
    }

    final Step sendApplication(byte[] plain) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try {
            wrapApplication(plain, out);
        } catch (SSLException e) {
            return Step.FAILED;
        }
        return send(out.toByteArray());
    }

    private void wrapApplication(byte[] plain, ByteArrayOutputStream out) throws SSLException {
        ByteBuffer in = ByteBuffer.wrap(plain);
        ByteBuffer net = Buffers.of().net(engine.getSession().getPacketBufferSize());
        do {
            net.clear();
            engine.wrap(in, net);
            net.flip();
            out.write(net.array(), 0, net.limit());
        } while (in.hasRemaining());
    }

    private Step nextFragment() {
        int length = Math.min(config.fragmentSize(), outgoing.length - sent);
        boolean more = sent + length < outgoing.length;
        boolean announce = sent == 0 && more;
        byte[] data = new byte[1 + (announce ? 4 : 0) + length];
        data[0] = flags((announce ? FLAG_LENGTH : 0) | (more ? FLAG_MORE : 0));
        int at = 1;
        if (announce) {
            data[1] = (byte) (outgoing.length >>> 24);
            data[2] = (byte) (outgoing.length >>> 16);
            data[3] = (byte) (outgoing.length >>> 8);
            data[4] = (byte) outgoing.length;
            at = 5;
        }
        System.arraycopy(outgoing, sent, data, at, length);
        sent += length;
        return Step.next(data);
    }

    /** Feeds the peer's TLS records to the engine: handshake output to {@code out}, decrypted data to {@code app}. */
    private void drive(byte[] message, ByteArrayOutputStream out, ByteArrayOutputStream application)
            throws SSLException {
        ByteBuffer in = ByteBuffer.wrap(message);
        Buffers buffers = Buffers.of();
        ByteBuffer app = buffers.app(engine.getSession().getApplicationBufferSize());
        ByteBuffer net = buffers.net(engine.getSession().getPacketBufferSize());
        while (true) {
            SSLEngineResult result;
            switch (engine.getHandshakeStatus()) {
                case NEED_TASK -> {
                    SslEngines.runTasks(engine);
                    continue;
                }
                case NEED_WRAP -> {
                    net.clear();
                    result = engine.wrap(buffers.empty, net);
                    net.flip();
                    out.write(net.array(), 0, net.limit());
                }
                case NEED_UNWRAP, NEED_UNWRAP_AGAIN -> {
                    if (!in.hasRemaining()
                            && engine.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.NEED_UNWRAP) {
                        return; // the peer's turn
                    }
                    app.clear();
                    result = engine.unwrap(in, app);
                    if (result.getStatus() == SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                        throw new SSLException("incomplete TLS record from the peer");
                    }
                    closed(result);
                    app.flip();
                    application.write(app.array(), 0, app.limit());
                }
                default -> {
                    if (!in.hasRemaining()) {
                        return;
                    }
                    app.clear();
                    result = engine.unwrap(in, app);
                    if (result.getStatus() == SSLEngineResult.Status.BUFFER_UNDERFLOW) {
                        throw new SSLException("incomplete TLS record from the peer");
                    }
                    closed(result);
                    app.flip();
                    application.write(app.array(), 0, app.limit());
                }
            }
            if (result.getHandshakeStatus() == SSLEngineResult.HandshakeStatus.FINISHED && !finished) {
                keys();
            }
        }
    }

    /**
     * The peer closed the tunnel (a close_notify): the conversation is over. A closed engine reads nothing more and
     * reports no handshake step, so whatever followed the alert in the message would be offered to it forever.
     */
    private static void closed(SSLEngineResult result) throws SSLException {
        if (result.getStatus() == SSLEngineResult.Status.CLOSED) {
            throw new SSLException("the peer closed the TLS tunnel");
        }
    }

    /** The MSK as the peer derives it ({@link EapTlsFormat#msk}). */
    private void keys() throws SSLException {
        msk = EapTlsFormat.msk((ExtendedSSLSession) engine.getSession(), type());
        finished = true;
    }

    /** The client's certificate, if it presented a valid one. */
    final java.security.cert.X509Certificate peerCertificate() {
        try {
            java.security.cert.Certificate[] chain = engine.getSession().getPeerCertificates();
            return chain.length > 0 && chain[0] instanceof java.security.cert.X509Certificate x ? x : null;
        } catch (javax.net.ssl.SSLPeerUnverifiedException e) {
            return null;
        }
    }

    /** The client's certificate subject, if it presented one. */
    final String peer() {
        try {
            return engine.getSession().getPeerPrincipal().getName();
        } catch (javax.net.ssl.SSLPeerUnverifiedException e) {
            return null;
        }
    }

    /**
     * A worker's TLS buffers, reused for every record it wraps or unwraps: before, each call allocated two of about
     * 16 KiB, some 780 KiB per PEAP login. Only used within one call (their contents go to the caller's streams), so a
     * conversation that moves to another worker finds nothing of its own in them. Sized for the largest session yet.
     */
    private static final class Buffers {
        // lives as long as the RADIUS server's fixed workers; holds no data between calls
        @SuppressWarnings("java:S5164")
        private static final ThreadLocal<Buffers> OF = ThreadLocal.withInitial(Buffers::new);

        final ByteBuffer empty = ByteBuffer.allocate(0);
        private ByteBuffer net = ByteBuffer.allocate(0);
        private ByteBuffer app = ByteBuffer.allocate(0);

        static Buffers of() {
            return OF.get();
        }

        ByteBuffer net(int size) {
            if (net.capacity() < size) {
                net = ByteBuffer.allocate(size);
            }
            return net.clear();
        }

        ByteBuffer app(int size) {
            if (app.capacity() < size) {
                app = ByteBuffer.allocate(size);
            }
            return app.clear();
        }
    }

    /**
     * The handshake as a trace tells it: the version and cipher, a new or a resumed session, the certificate this
     * server sent and, when the method asks for one, the client's and how its revocation was checked.
     */
    private void traceHandshake(Tracer.Trace t, boolean resumed) {
        javax.net.ssl.SSLSession s = engine.getSession();
        t.note(
                Tracer.Stage.TLS,
                "TLS " + s.getProtocol() + ", " + s.getCipherSuite()
                        + (resumed ? ", a session resumed from an earlier login" : ", a new session"));
        if (resumed) {
            return; // no certificates were sent this time
        }
        java.security.cert.Certificate[] sent = s.getLocalCertificates();
        if (sent != null && sent.length > 0 && sent[0] instanceof java.security.cert.X509Certificate x) {
            t.note(
                    Tracer.Stage.TLS,
                    "TLS server certificate sent: " + describe(x)
                            + (sent.length > 1
                                    ? ", with " + (sent.length - 1) + (sent.length == 2 ? " issuer" : " issuers")
                                            + " in its chain"
                                    : ""));
        }
        if (clientCertificate()) {
            try {
                java.security.cert.Certificate[] peer = s.getPeerCertificates();
                if (peer.length > 0 && peer[0] instanceof java.security.cert.X509Certificate x) {
                    t.note(
                            Tracer.Stage.TLS,
                            "TLS client certificate: " + describe(x) + "; revocation "
                                    + switch (config.context().revocation()) {
                                        case NONE -> "not checked";
                                        case CRL -> "checked by CRL";
                                        case OCSP -> "checked by OCSP";
                                    });
                }
            } catch (javax.net.ssl.SSLPeerUnverifiedException e) {
                t.note(Tracer.Stage.TLS, "TLS client certificate: none sent");
            }
        }
    }

    /** A certificate in words: its subject, issuer and last day, with the days left (a trace never shows keys). */
    static String describe(java.security.cert.X509Certificate x) {
        java.time.Instant until = x.getNotAfter().toInstant();
        long days = java.time.Duration.between(java.time.Instant.now(), until).toDays();
        return x.getSubjectX500Principal().getName() + ", issued by "
                + x.getIssuerX500Principal().getName()
                + ", valid until " + until.atZone(java.time.ZoneOffset.UTC).toLocalDate()
                + (days < 0 ? " (expired)" : " (" + days + (days == 1 ? " day" : " days") + " left)");
    }
}

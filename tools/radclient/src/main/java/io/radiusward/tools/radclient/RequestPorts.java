/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import io.radiusward.radius.codec.DecodeStatus;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusPacket;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.function.IntFunction;
import java.util.function.IntPredicate;
import org.agrona.concurrent.UnsafeBuffer;

/**
 * The network side of a load generator, as a NAS does it. Over UDP: requests over several ports (256 identifiers each),
 * answers matched by port and identifier and checked with the secret, the identical datagram sent again on a timeout
 * and given up after the retries. Over a stream ({@link Transport}: plain TCP or RadSec): long-lived connections to each
 * server (256 identifiers each); a request is not sent again on its connection (RFC 6613 §2.6.1), so a timeout gives it
 * up, while requests in flight on a connection that closed go out again once it is open. The generators decide what to
 * send and what an answer counts as.
 */
final class RequestPorts<R extends RequestPorts.Outstanding> implements AutoCloseable {

    /**
     * How far sending may fall behind the rate and still catch up. A stall of the process (GC, a busy host) of up to
     * this long is made good by sending faster for a moment, so the delivered rate is the requested one; only a longer
     * stall drops its share instead of bursting it all at once.
     */
    static final long CATCH_UP_NANOS = 100_000_000L;

    /** Timeouts are seconds long: scanning every request in flight on each turn would only burn CPU. */
    private static final long TIMEOUT_SCAN_NANOS = 10_000_000L;

    /**
     * The pause before connecting a dropped stream again, doubled up to {@link #RECONNECT_MAX_NANOS} while the server
     * keeps dropping it (a server at its connection limit closes new ones right away), as a NAS backs off.
     */
    static final long RECONNECT_MIN_NANOS = 100_000_000L;

    static final long RECONNECT_MAX_NANOS = 5_000_000_000L;

    /** A request sent and not answered yet. */
    static class Outstanding {
        byte[] bytes;
        int identifier;
        /** Index of the server it goes to. */
        int server;

        int attempts;
        long firstSentNanos;
        long deadlineNanos;
    }

    /** The datagram of a request with this identifier. */
    interface Encoder<R> {
        byte[] encode(R request, int identifier);
    }

    interface Answered<R> {
        void answered(R request, RadiusPacket answer, long latencyMicros) throws IOException;
    }

    interface GaveUp<R> {
        void gaveUp(R request) throws IOException;
    }

    private final Selector selector;
    private final List<RequestPort<R>> ports = new ArrayList<>();
    private final List<StreamLink<R>> links = new ArrayList<>();
    private final List<InetSocketAddress> servers;
    private final byte[] secret;
    private final long timeoutNanos;
    private final int retries;
    private final boolean retryOtherServer;
    /** How requests are encoded, as {@link #send} was given it: a request moved to another server is signed again. */
    private Encoder<R> encoder;
    /** Requests of a broken stream sent again through another server's link ({@link #retryOtherServer}). */
    private long movedToOtherServer;

    private final IntPredicate answerCode;
    private final Random random;
    private final RadiusAuthenticator authenticator = new RadiusAuthenticator();
    private final RadiusPacket answer = new RadiusPacket();
    private final ByteBuffer receive = ByteBuffer.allocate(RadiusPacket.MAX_LENGTH);
    private int inFlight;
    private long nextTimeoutScan;
    private long retransmissions;
    private long unmatched;
    private long reconnects;
    private long sendStalls;
    private long sendDropped;
    private long reconnectedAt;
    private long reconnectNanos = -1;

    /**
     * @param retryOtherServer a retransmission goes to the next server
     * @param answerCode the codes that answer these requests
     */
    RequestPorts(
            int count,
            List<InetSocketAddress> servers,
            byte[] secret,
            Duration timeout,
            int retries,
            boolean retryOtherServer,
            IntPredicate answerCode,
            Random random,
            IntFunction<R[]> array)
            throws IOException {
        this(count, Transport.UDP, servers, secret, timeout, retries, retryOtherServer, answerCode, random, array);
    }

    /**
     * @param count UDP ports (UDP only; a stream transport opens {@link Transport#connections} per server instead)
     */
    RequestPorts(
            int count,
            Transport transport,
            List<InetSocketAddress> servers,
            byte[] secret,
            Duration timeout,
            int retries,
            boolean retryOtherServer,
            IntPredicate answerCode,
            Random random,
            IntFunction<R[]> array)
            throws IOException {
        this.servers = servers;
        this.secret = secret;
        this.timeoutNanos = timeout.toNanos();
        this.retries = retries;
        this.retryOtherServer = retryOtherServer;
        this.answerCode = answerCode;
        this.random = random;
        this.selector = Selector.open();
        try {
            if (transport.stream()) {
                for (int s = 0; s < servers.size(); s++) {
                    for (int c = 0; c < transport.connections(); c++) {
                        StreamLink<R> link = new StreamLink<>(
                                s, servers.get(s), transport.tls(), transport.kind() == Transport.Kind.DTLS, array);
                        link.connect(selector);
                        links.add(link);
                    }
                }
            } else {
                for (int i = 0; i < count; i++) {
                    ports.add(new RequestPort<>(selector, RequestPort.localAddress(servers), array));
                }
            }
        } catch (IOException | RuntimeException e) {
            close();
            throw e;
        }
    }

    /**
     * Waits until every link is open, at most {@code max}, and returns how long it waited. Requests sent before would
     * wait in their links and go out together once they open: a burst no NAS sends, which over DTLS overflows the
     * server's socket buffer and is then measured as retransmissions. UDP has no links and does not wait.
     */
    long awaitOpen(Duration max) throws IOException {
        long started = System.nanoTime();
        long deadline = started + max.toNanos();
        while (System.nanoTime() < deadline) {
            boolean open = true;
            for (StreamLink<R> link : links) {
                open &= link.state() == StreamLink.State.OPEN;
            }
            if (open) {
                break;
            }
            receive((r, answer, latency) -> {}); // drives the connects and handshakes; nothing is in flight yet
            expire(System.nanoTime(), r -> {});
        }
        return System.nanoTime() - started;
    }

    /** Ports for {@code rate} requests a second: identifiers for what may be in flight during a timeout. */
    static int portsFor(int rate, Duration timeout, int minimum) {
        return Math.max(minimum, rate * (int) Math.max(1, timeout.toSeconds()) / 200 + 1);
    }

    /** Whether a request can be sent now: a port has an identifier free. */
    boolean hasFree() {
        for (StreamLink<R> l : links) {
            if (!l.freeIds.isEmpty()) {
                return true;
            }
        }
        for (RequestPort<R> p : ports) {
            if (!p.freeIds.isEmpty()) {
                return true;
            }
        }
        return false;
    }

    int inFlight() {
        return inFlight;
    }

    /** Sends {@code r} to its server from a port with a free identifier ({@link #hasFree} first). */
    void send(R r, long now, Encoder<R> encoder) throws IOException {
        this.encoder = encoder;
        if (!links.isEmpty()) {
            sendOnLink(r, now, encoder);
            return;
        }
        RequestPort<R> port = null;
        int base = random.nextInt(ports.size());
        for (int i = 0; i < ports.size() && port == null; i++) {
            RequestPort<R> candidate = ports.get((base + i) % ports.size());
            if (!candidate.freeIds.isEmpty()) {
                port = candidate;
            }
        }
        if (port == null) {
            throw new IllegalStateException("no identifier free: ask hasFree() first");
        }
        int id = port.freeIds.poll();
        r.identifier = id;
        r.bytes = encoder.encode(r, id);
        port.inFlight[id] = r;
        r.firstSentNanos = now;
        r.attempts = 1;
        r.deadlineNanos = now + timeoutNanos;
        transmit(port, r.bytes, servers.get(r.server));
        inFlight++;
    }

    /**
     * On an open link of the request's server with an identifier free, or else an open one of any server, or else any
     * (the request waits for it to open).
     */
    private void sendOnLink(R r, long now, Encoder<R> encoder) throws IOException {
        StreamLink<R> link = null;
        int base = random.nextInt(links.size());
        for (int pass = 0; pass < 3 && link == null; pass++) {
            for (int i = 0; i < links.size() && link == null; i++) {
                StreamLink<R> candidate = links.get((base + i) % links.size());
                boolean open = candidate.state() == StreamLink.State.OPEN;
                if (!candidate.freeIds.isEmpty()
                        && (pass == 2 || open)
                        && (pass != 0 || candidate.server == r.server)) {
                    link = candidate;
                }
            }
        }
        if (link == null) {
            throw new IllegalStateException("no identifier free: ask hasFree() first");
        }
        int id = link.freeIds.poll();
        r.identifier = id;
        r.server = link.server;
        r.bytes = encoder.encode(r, id);
        link.inFlight[id] = r;
        r.firstSentNanos = now;
        r.attempts = 1;
        r.deadlineNanos = now + timeoutNanos;
        inFlight++;
        try {
            link.write(r.bytes);
        } catch (IOException e) {
            dropped(link, now); // the server closed it meanwhile: the request goes out again when it reconnects
        }
    }

    /** Waits up to a millisecond for answers; each authentic one is handed over with its latency. */
    void receive(Answered<R> answered) throws IOException {
        selector.select(1);
        for (SelectionKey key : selector.selectedKeys()) {
            if (key.attachment() instanceof StreamLink<?> l) {
                @SuppressWarnings("unchecked")
                StreamLink<R> link = (StreamLink<R>) l;
                try {
                    link.ready((from, buffer, length) -> {
                        R r = match(link.inFlight, link.freeIds, buffer.array(), buffer.position(), length);
                        if (r != null) {
                            inFlight--;
                            link.backoffNanos = RECONNECT_MIN_NANOS; // the stream works
                            answered.answered(r, answer, (System.nanoTime() - r.firstSentNanos) / 1000);
                        }
                    });
                } catch (IOException e) {
                    dropped(link, System.nanoTime()); // a NAS connects again after a pause and resends
                }
                continue;
            }
            RequestPort<R> port = RequestPort.<R>of(key);
            while (true) {
                receive.clear();
                if (port.channel.receive(receive) == null) {
                    break;
                }
                R r = match(port.inFlight, port.freeIds, receive.array(), 0, receive.position());
                if (r != null) {
                    inFlight--;
                    answered.answered(r, answer, (System.nanoTime() - r.firstSentNanos) / 1000);
                }
            }
        }
        selector.selectedKeys().clear();
    }

    private R match(R[] inFlight, java.util.ArrayDeque<Integer> freeIds, byte[] bytes, int offset, int length) {
        if (answer.wrap(new UnsafeBuffer(bytes, offset, length), 0, length) != DecodeStatus.OK
                || !answerCode.test(answer.code())) {
            unmatched++;
            return null;
        }
        int id = answer.identifier();
        R r = inFlight[id];
        if (r == null || !authenticator.verifyResponse(answer, new UnsafeBuffer(r.bytes), 4, secret)) {
            unmatched++;
            return null;
        }
        inFlight[id] = null;
        freeIds.add(id);
        return r;
    }

    /**
     * Closes every stream and connects it again at once, as after a RADIUS server restart: the reconnect storm. Requests
     * in flight go out again once their stream is open; {@link #reconnectNanos} tells how long until every stream was.
     */
    void reconnectAll() throws IOException {
        reconnectedAt = System.nanoTime();
        reconnectNanos = -1;
        for (StreamLink<R> link : links) {
            link.close();
        }
        for (StreamLink<R> link : links) {
            reopen(link);
        }
    }

    /** How long the last {@link #reconnectAll} took until every stream was open again, -1 while it lasts or before. */
    long reconnectNanos() {
        if (reconnectedAt != 0 && reconnectNanos < 0) {
            long last = 0;
            for (StreamLink<R> link : links) {
                if (link.state() != StreamLink.State.OPEN || link.openedNanos() < reconnectedAt) {
                    return -1;
                }
                last = Math.max(last, link.openedNanos());
            }
            reconnectNanos = last - reconnectedAt;
        }
        return reconnectNanos;
    }

    /** The server dropped {@code link}: connect it again after its back-off, which doubles for the next time. */
    private void dropped(StreamLink<R> link, long now) {
        link.close();
        link.reconnectAtNanos = now + link.backoffNanos;
        link.backoffNanos = Math.min(link.backoffNanos * 2, RECONNECT_MAX_NANOS);
    }

    /** Streams dropped by the server and connected again after their back-off. */
    long reconnects() {
        return reconnects;
    }

    /** Connects a stream again and queues its requests in flight, to go out once it is open. */
    private void reopen(StreamLink<R> link) throws IOException {
        link.close();
        link.connect(selector);
        long now = System.nanoTime();
        for (R r : link.inFlight) {
            if (r != null) {
                r.attempts++;
                r.deadlineNanos = now + timeoutNanos;
                link.write(r.bytes);
                retransmissions++;
            }
        }
    }

    /**
     * Requests past their deadline: sent again, the identical datagram from the same port like a NAS, until the
     * retries are used up; then given up.
     */
    void expire(long now, GaveUp<R> gaveUp) throws IOException {
        if (now < nextTimeoutScan) {
            return;
        }
        nextTimeoutScan = now + TIMEOUT_SCAN_NANOS;
        long patience = timeoutNanos * (retries + 1L);
        for (StreamLink<R> link : links) {
            if (link.reconnectAtNanos != 0 && now >= link.reconnectAtNanos) {
                if (retryOtherServer) {
                    moveToOtherServer(link, now); // first: what goes to another server is not resent here
                }
                link.reconnectAtNanos = 0;
                reconnects++;
                try {
                    reopen(link);
                } catch (IOException e) {
                    dropped(link, now);
                }
            }
            if (link.datagram()
                    && link.state() == StreamLink.State.HANDSHAKING
                    && now - link.connectedNanos() > timeoutNanos) {
                // a DTLS flight lost on the way: the handshake begins again, as after a timeout of all its flights
                dropped(link, now);
            }
            if (link.state() != StreamLink.State.OPEN) {
                if (retryOtherServer) {
                    moveToOtherServer(link, now); // as a NAS whose connection broke: its other server
                }
                // its requests wait for it to open (a reconnect storm is measured, not counted as losses), but no
                // longer than all their attempts would have taken: a server refusing the stream does not stall the run
                for (int id = 0; id < RequestPort.IDS; id++) {
                    R r = link.inFlight[id];
                    if (r != null && now - r.firstSentNanos > patience) {
                        link.inFlight[id] = null;
                        link.freeIds.add(id);
                        inFlight--;
                        gaveUp.gaveUp(r);
                    }
                }
                continue;
            }
            for (int id = 0; id < RequestPort.IDS; id++) {
                R r = link.inFlight[id];
                if (r != null && now > r.deadlineNanos && link.datagram() && r.attempts <= retries) {
                    // DTLS is a datagram transport: the same request again on its association, like a NAS (RFC 7360)
                    r.attempts++;
                    r.deadlineNanos = now + timeoutNanos;
                    retransmissions++;
                    try {
                        link.write(r.bytes);
                    } catch (IOException e) {
                        dropped(link, now);
                    }
                } else if (r != null
                        && now > r.deadlineNanos
                        && retryOtherServer
                        && r.attempts <= retries
                        && moveToOtherServer(link, id, r, now)) {
                    continue; // no answer on this connection: through another server, as a NAS fails over
                } else if (r != null && now > r.deadlineNanos) {
                    link.inFlight[id] = null; // not sent again on the same connection (RFC 6613 §2.6.1)
                    link.freeIds.add(id);
                    inFlight--;
                    gaveUp.gaveUp(r);
                }
            }
        }
        for (RequestPort<R> port : ports) {
            for (int id = 0; id < RequestPort.IDS; id++) {
                R r = port.inFlight[id];
                if (r == null || now <= r.deadlineNanos) {
                    continue;
                }
                if (r.attempts <= retries) {
                    if (retryOtherServer) {
                        r.server = (r.server + 1) % servers.size();
                    }
                    r.attempts++;
                    r.deadlineNanos = now + timeoutNanos;
                    transmit(port, r.bytes, servers.get(r.server));
                    retransmissions++;
                } else {
                    port.inFlight[id] = null;
                    port.freeIds.add(id);
                    inFlight--;
                    gaveUp.gaveUp(r);
                }
            }
        }
    }

    /**
     * The requests of a stream that broke, with attempts left, sent again on an open link of another server at once
     * (no answer comes on a broken connection): with an identifier free there and signed again for it (RFC 6613 §2.6.1: a request is never sent
     * again on the same connection, but may go to another server). Without such a link they wait for theirs.
     */
    private void moveToOtherServer(StreamLink<R> broken, long now) {
        for (int id = 0; id < RequestPort.IDS; id++) {
            R r = broken.inFlight[id];
            if (r != null && r.attempts <= retries && !moveToOtherServer(broken, id, r, now)) {
                return; // no other server open: they wait for their own link
            }
        }
    }

    /**
     * Request {@code r}, identifier {@code id} on {@code from}, sent again on an open link of another server; false
     * when no other server has one with an identifier free.
     */
    private boolean moveToOtherServer(StreamLink<R> from, int id, R r, long now) {
        StreamLink<R> target = null;
        for (StreamLink<R> candidate : links) {
            if (candidate.server != from.server
                    && candidate.state() == StreamLink.State.OPEN
                    && !candidate.freeIds.isEmpty()) {
                target = candidate;
                break;
            }
        }
        if (target == null) {
            return false;
        }
        from.inFlight[id] = null;
        from.freeIds.add(id);
        int moved = target.freeIds.poll();
        r.identifier = moved;
        r.server = target.server;
        r.bytes = encoder.encode(r, moved); // a new identifier: signed again
        r.attempts++;
        r.deadlineNanos = now + timeoutNanos;
        target.inFlight[moved] = r;
        retransmissions++;
        movedToOtherServer++;
        try {
            target.write(r.bytes);
        } catch (IOException e) {
            dropped(target, now); // it broke too: the request waits there, or moves on next time
        }
        return true;
    }

    /** Requests of broken streams sent again through another server. */
    long movedToOtherServer() {
        return movedToOtherServer;
    }

    /**
     * A non-blocking send returns 0 when the socket buffer is momentarily full and the datagram is then not sent
     * at all; retry briefly instead of losing it, and count what still could not be sent.
     */
    private void transmit(RequestPort<R> port, byte[] bytes, InetSocketAddress server) throws IOException {
        ByteBuffer datagram = ByteBuffer.wrap(bytes);
        for (int attempt = 0; attempt < 1000; attempt++) {
            if (port.channel.send(datagram, server) > 0) {
                return;
            }
            sendStalls++;
            java.util.concurrent.locks.LockSupport.parkNanos(50_000);
        }
        sendDropped++;
    }

    long retransmissions() {
        return retransmissions;
    }

    /** Answers that matched no request in flight (late, duplicate or not authentic). */
    long unmatched() {
        return unmatched;
    }

    /** Sends that found the socket buffer full. */
    long sendStalls() {
        return sendStalls;
    }

    /** Datagrams that could not be sent at all. */
    long sendDropped() {
        return sendDropped;
    }

    @Override
    public void close() throws IOException {
        for (StreamLink<R> link : links) {
            link.close();
        }
        for (RequestPort<R> port : ports) {
            port.channel.close();
        }
        selector.close();
    }
}

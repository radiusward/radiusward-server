/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static javax.net.ssl.SSLEngineResult.HandshakeStatus.NOT_HANDSHAKING;

import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.server.RadsecAgent.Counter;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicIntegerArray;
import javax.net.ssl.SSLEngine;
import org.agrona.DirectBuffer;
import org.agrona.concurrent.UnsafeBuffer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * RADIUS over DTLS 1.2 (RFC 7360, ADR 0038), driven by the {@link RadsecAgent}'s thread and selector: one association
 * per NAS address and port, each with its {@link SSLEngine}, its NAS entry bound after the handshake as for TCP, one
 * RADIUS packet per record. Associations take the route slots after the TCP connections ({@code routeOffset}), so
 * replies and CoA requests find them the same way. Handshake flights are retransmitted on a doubling timer (RFC 6347
 * §4.2.4); a new ClientHello from the address of an established association replaces it (the NAS restarted, §4.2.8);
 * datagrams that are not DTLS, or not from an association or a ClientHello, are silently discarded.
 */
final class DtlsServer {

    private static final Logger LOG = LogManager.getLogger(RadsecAgent.class);

    private final RadsecConfig config;
    private final NasRegistry registry;
    private final RadsecPeers peers;
    /** The stream entries, DTLS's among them, which a reload replaces (S4). */
    private final RadsecLink link;

    private final int routeOffset;
    private final PeerSlots<Association> associations;
    private final HandshakeTasks tasks;
    private final EnumCounters<Counter> counts = new EnumCounters<>(Counter.class);
    private final ByteBuffer reply = ByteBuffer.allocate(RadiusPacket.MAX_LENGTH);

    /**
     * One DTLS socket: {@code default}'s, or one of another virtual server (ADR 0074, V5c), attached to its key. Its
     * associations by peer address are its own, so one address may talk to two virtual servers; their slots and
     * routes are shared by all.
     */
    static final class Socket {
        final int virtualServer;
        final String name;
        final DatagramChannel channel;
        final Map<InetSocketAddress, Association> byAddress = new HashMap<>();
        /**
         * New handshakes from the address and port of an established association (a NAS that restarted, or someone
         * using its address): each takes the association's place once it finishes, and not before.
         */
        final Map<InetSocketAddress, Association> restarting = new HashMap<>();

        Socket(int virtualServer, String name, DatagramChannel channel) {
            this.virtualServer = virtualServer;
            this.name = name;
            this.channel = channel;
        }

        int localPort() {
            try {
                return ((InetSocketAddress) channel.getLocalAddress()).getPort();
            } catch (IOException e) {
                return -1;
            }
        }
    }

    /** The agent's listeners, which the sockets join to be found by virtual server and closed. */
    private Listeners listeners = new Listeners();

    private final List<Socket> sockets = new java.util.ArrayList<>(); // the agent's thread only
    private Selector selector;
    /** The credentials a virtual server's socket uses: its own, or default's. */
    private final java.util.function.IntFunction<TlsCredentials> credentialsOf;

    private final VirtualServers virtualServers;
    private ByteBuffer datagramIn;
    private ByteBuffer datagramOut;
    private long now;

    /**
     * @param link the stream entries, DTLS's by name among them ({@link RadsecLink#entries}), which a reload replaces
     * @param connectedNas established peers per NAS index, shared with the TCP connections (CoA goes to any)
     * @param routeOffset the first route slot of the associations: the number of TCP connection slots
     * @param servers the virtual servers whose DTLS sockets it binds besides {@code default}'s, each with a pool of
     *     associations of its own (ADR 0074)
     */
    DtlsServer(
            RadsecConfig config,
            NasRegistry registry,
            RadsecPeers peers,
            RadsecLink link,
            AtomicIntegerArray connectedNas,
            int routeOffset,
            HandshakeTasks tasks,
            VirtualServers servers,
            java.util.function.IntFunction<TlsCredentials> credentialsOf) {
        this.credentialsOf = credentialsOf;
        this.virtualServers = servers;
        this.config = config;
        this.tasks = tasks;
        this.registry = registry;
        this.peers = peers;
        this.link = link;
        this.routeOffset = routeOffset;
        this.associations = new PeerSlots<>(
                ConnectionPool.TABLE,
                PeerSlots.sizes(config.dtls().associations(), servers, ConnectionPool.DTLS),
                connectedNas);
    }

    /** One DTLS association: a NAS address and port, its engine, and the plaintext of the record being read. */
    final class Association implements EngineLoop.Datagram {
        final Socket socket;
        final int index;
        final int generation;
        final SSLEngine engine;
        final InetSocketAddress remote;
        final long openedAt;
        final long startedAt = System.currentTimeMillis(); // to compare with the TLS session's creation time
        final ByteBuffer appIn;
        final UnsafeBuffer appView;
        long lastActivity;
        long nextRetransmit;
        long retransmitInterval;
        int nas = -1;
        /** The {@link StreamClients#serial} of the table it was bound to its NAS entry with. */
        long boundSerial;
        /** A handshake from an established association's address: in {@link Socket#restarting} until it finishes. */
        boolean restart;
        /** Its handshake tasks run on the handshake threads; datagrams meanwhile are dropped (the NAS retransmits). */
        boolean tasksPending;
        /** The rest of the datagram that was being read when the tasks started. */
        ByteBuffer rest;

        Association(
                Socket socket,
                int index,
                int generation,
                SSLEngine engine,
                InetSocketAddress remote,
                long now,
                long retransmit) {
            this.socket = socket;
            this.index = index;
            this.generation = generation;
            this.engine = engine;
            this.remote = remote;
            this.openedAt = now;
            this.lastActivity = now;
            this.retransmitInterval = retransmit;
            this.nextRetransmit = now + retransmit;
            appIn = ByteBuffer.allocate(engine.getSession().getApplicationBufferSize() + RadiusPacket.MAX_LENGTH);
            appView = new UnsafeBuffer(appIn);
        }

        @Override
        public SSLEngine engine() {
            return engine;
        }

        @Override
        public boolean open() {
            return associations.holds(index, this);
        }

        /** Certificate checks and OCSP: never on the agent's thread. */
        @Override
        public boolean handshakeTasks(ByteBuffer in) throws IOException {
            startTasks(this, in);
            return false;
        }

        @Override
        public void wrap(ByteBuffer plain) throws IOException {
            EngineLoop.wrap(this, plain, datagramOut);
        }

        @Override
        public void finished() throws IOException {
            established(this);
        }

        @Override
        public void record(int length) {
            DtlsServer.this.record(this, length);
        }

        @Override
        public void transmit(ByteBuffer datagram) throws IOException {
            socket.channel.send(datagram, remote); // a full socket buffer drops it: the peer retransmits
        }
    }

    /** The virtual servers whose DTLS sockets it opens besides {@code default}'s; before {@link #open}. */
    PeerSlots<Association> associations() {
        return associations;
    }

    /** Binds the UDP sockets, {@code default}'s and every virtual server's, and registers them with the selector. */
    void open(Selector selector, Listeners listeners) throws IOException {
        this.listeners = listeners;
        this.selector = selector;
        datagramIn = ByteBuffer.allocate(1 << 16);
        datagramOut = ByteBuffer.allocate(1 << 16);
        bind(selector, 0, VirtualServers.DEFAULT, config.host(), config.dtls().port());
        LOG.info("listening for RADIUS over DTLS on {}", sockets.get(0).channel.getLocalAddress());
        for (VirtualServers.VirtualServer v : virtualServers.all()) {
            if (v.index() > 0 && v.dtlsPort() >= 0) {
                String where = v.host() + ":" + v.dtlsPort() + "/udp (virtual-server." + v.name() + ".dtls.port)";
                try {
                    bind(selector, v.index(), v.name(), v.host(), v.dtlsPort());
                } catch (IOException e) {
                    throw new IOException("cannot bind the DTLS socket " + where + ": " + e.getMessage(), e);
                }
                LOG.info(
                        "listening for RADIUS over DTLS of virtual server {} on {}",
                        v.name(),
                        sockets.getLast().channel.getLocalAddress());
            }
        }
    }

    private void bind(Selector selector, int virtualServer, String name, String host, int port) throws IOException {
        Socket socket = socket(selector, virtualServer, name, host, port);
        listeners.add(virtualServer, PortKind.DTLS, host, port, socket.channel); // found and closed with the others
    }

    /**
     * A virtual server's DTLS socket a reload opened (V5): bound and registered; the agent's listeners keep it.
     */
    java.nio.channels.NetworkChannel open(VirtualServers.VirtualServer v, Listeners.Listener listener)
            throws IOException {
        return socket(selector, v.index(), v.name(), v.host(), v.dtlsPort()).channel;
    }

    /** A DTLS socket being closed (V5): its associations first, then it is no longer read. */
    void closeSocket(Listeners.Listener listener) {
        for (java.util.Iterator<Socket> it = sockets.iterator(); it.hasNext(); ) {
            Socket socket = it.next();
            if (socket.channel != listener.channel()) {
                continue;
            }
            for (Association a : new java.util.ArrayList<>(socket.byAddress.values())) {
                close(a);
            }
            it.remove();
        }
    }

    private Socket socket(Selector selector, int virtualServer, String name, String host, int port) throws IOException {
        DatagramChannel channel = DatagramChannel.open();
        try {
            if (config.dtls().receiveBuffer() > 0) {
                // the kernel's default (about 200 KB on Linux) drops datagrams in a burst before the agent reads them
                channel.setOption(
                        java.net.StandardSocketOptions.SO_RCVBUF, config.dtls().receiveBuffer());
            }
            channel.bind(new InetSocketAddress(host, port));
            channel.configureBlocking(false);
            Socket socket = new Socket(virtualServer, name, channel);
            channel.register(selector, SelectionKey.OP_READ, socket);
            sockets.add(socket);
            return socket;
        } catch (IOException | RuntimeException e) {
            channel.close();
            throw e;
        }
    }

    /** The route of an association: its slot after the TCP connections. */
    private long route(Association a) {
        return RadsecLink.route(routeOffset + a.index, a.generation);
    }

    /** The datagrams waiting on {@code socket}, a bounded number per call. */
    void receive(Socket socket, long time) throws IOException {
        now = time;
        for (int n = 0; n < 64; n++) {
            datagramIn.clear();
            InetSocketAddress from = (InetSocketAddress) socket.channel.receive(datagramIn);
            if (from == null) {
                return;
            }
            datagramIn.flip();
            Association a = socket.byAddress.get(from);
            try {
                if (a != null && a.nas >= 0) {
                    // RFC 6347 §4.2.8: a ClientHello from an established association's address starts a handshake
                    // beside it. The association stays, and keeps its packets, until the new one has finished:
                    // a datagram with a forged source address proves nothing and closes nothing.
                    Association established = a;
                    Association again = socket.restarting.get(from);
                    if (again == null && clientHello(datagramIn)) {
                        a = null; // a fault from here on is the new handshake's
                        again = associate(socket, from, true);
                        if (again == null) {
                            continue;
                        }
                    }
                    a = again != null && ofAHandshake(datagramIn) ? again : established;
                }
                if (a == null) {
                    a = socket.restarting.get(from); // the association it stood beside is gone: it goes on alone
                }
                if (a == null) {
                    a = associate(socket, from, false);
                    if (a == null) {
                        continue;
                    }
                }
                if (a.tasksPending) {
                    continue;
                }
                a.lastActivity = now;
                progress(a, datagramIn);
            } catch (IOException | RuntimeException e) {
                if (a == null) {
                    LOG.debug("DTLS ClientHello from {} not taken: {}", from, e.toString());
                    continue;
                }
                failed(a, e);
            }
        }
    }

    private void failed(Association a, Exception e) {
        if (a.nas < 0 && !(e instanceof RadsecPeers.Refused)) {
            counts.increment(Counter.HANDSHAKES_FAILED);
            LOG.debug("DTLS handshake with {} failed: {}", a.remote, e.getMessage());
        }
        close(a);
    }

    /** An association's handshake tasks are done ({@link HandshakeTasks#poll}): driven on over the rest of its datagram. */
    void resume(Object waiting, long time) {
        if (!(waiting instanceof Association a) || !associations.holds(a.index, a)) {
            return; // closed meanwhile
        }
        now = time;
        a.tasksPending = false;
        ByteBuffer in = a.rest == null ? EngineLoop.EMPTY : a.rest;
        a.rest = null;
        try {
            progress(a, in);
        } catch (IOException | RuntimeException e) {
            failed(a, e);
        }
    }

    /** Hands the engine's tasks to the handshake threads, keeping what is left of the datagram. */
    private void startTasks(Association a, ByteBuffer in) throws IOException {
        if (!tasks.submit(a.engine, a)) {
            counts.increment(Counter.HANDSHAKE_POOL_FULL);
            throw new javax.net.ssl.SSLException("handshake pool full");
        }
        a.tasksPending = true;
        a.rest = in.hasRemaining() ? ByteBuffer.allocate(in.remaining()).put(in).flip() : null;
    }

    /**
     * A new association for a ClientHello from an address that a NAS entry allows over DTLS (or any, while entries
     * are identified by certificate alone); {@code null} when the datagram is dropped.
     */
    private Association associate(Socket socket, InetSocketAddress from, boolean restart) throws IOException {
        if (!clientHello(datagramIn)) {
            counts.increment(Counter.NOT_ASSOCIATED);
            return null;
        }
        NasClient nas = registry.lookup(socket.virtualServer, from.getAddress()); // its socket's virtual server only
        StreamClients entries = link.entries();
        if ((nas == null || !entries.dtls().containsKey(nas.name()))
                && entries.dtlsByCertificate().of(socket.virtualServer).isEmpty()) { // its own virtual server's
            counts.increment(Counter.NAS_REFUSED); // no state for strangers
            return null;
        }
        int index = associations.free(socket.virtualServer); // its virtual server's own pool
        if (index < 0) {
            counts.increment(Counter.CONNECTIONS_REFUSED);
            return null;
        }
        SSLEngine engine = credentialsOf // its socket's virtual server's certificate (ADR 0074)
                .apply(socket.virtualServer)
                .currentDtls()
                .createSSLEngine(from.getHostString(), from.getPort());
        engine.setUseClientMode(false);
        engine.setNeedClientAuth(true);
        engine.setEnabledProtocols(new String[] {"DTLSv1.2"});
        Association a = new Association(
                socket,
                index,
                associations.generation(index),
                engine,
                from,
                now,
                config.dtls().retransmit().toNanos());
        engine.beginHandshake();
        associations.open(index, a);
        a.restart = restart;
        (restart ? socket.restarting : socket.byAddress).put(from, a);
        counts.increment(Counter.CONNECTIONS_ACCEPTED);
        return a;
    }

    /**
     * A DTLS handshake record carrying a ClientHello in epoch 0: content type 22, version 254.x, epoch 0, and handshake
     * type 1 after the 13-byte record header.
     */
    /**
     * Whether a datagram from an established association's address belongs to a new handshake beside it rather than
     * to the association: a handshake or ChangeCipherSpec record (types 22 and 20; the association sends neither, as
     * it does not renegotiate), or anything of epoch 0, which the association left when it was established.
     */
    static boolean ofAHandshake(ByteBuffer d) {
        int at = d.position();
        if (d.remaining() < 13) {
            return false;
        }
        int type = d.get(at);
        return type == 22 || type == 20 || (d.get(at + 3) == 0 && d.get(at + 4) == 0);
    }

    static boolean clientHello(ByteBuffer d) {
        int at = d.position();
        return d.remaining() >= 14
                && d.get(at) == 22
                && (d.get(at + 1) & 0xFF) == 0xFE
                && d.get(at + 3) == 0
                && d.get(at + 4) == 0
                && d.get(at + 13) == 1;
    }

    /** Drives an association's engine over one datagram: handshake steps, then each record's RADIUS packet. */
    private void progress(Association a, ByteBuffer in) throws IOException {
        if (!EngineLoop.unwrap(a, in, a.appIn)) {
            close(a);
        }
    }

    /** One decrypted record: a whole RADIUS packet, else silently discarded (RFC 7360 §3: as over UDP). */
    private void record(Association a, int length) {
        if (a.nas < 0) {
            return;
        }
        int declared = length >= 4 ? a.appView.getShort(2, java.nio.ByteOrder.BIG_ENDIAN) & 0xFFFF : -1;
        if (declared < RadiusPacket.HEADER_LENGTH || declared > length) {
            counts.increment(Counter.MALFORMED);
            return;
        }
        a.lastActivity = now;
        if (!peers.forward(route(a), a.nas, a.appView, a.appView.getByte(0) & 0xFF, 0, declared, counts, false)) {
            counts.increment(Counter.DROPPED); // a datagram: the NAS retransmits
        }
    }

    private void established(Association a) throws IOException {
        if (a.nas >= 0) {
            return;
        }
        StreamClients entries = link.entries(); // one table for the whole decision, as a reload may replace it
        a.nas = peers.nasOf(
                a.socket.virtualServer,
                a.engine,
                a.remote,
                entries.dtlsClients(),
                entries.dtls(),
                entries.dtlsByCertificate().of(a.socket.virtualServer),
                "DTLS",
                counts);
        a.boundSerial = entries.serial;
        associations.established(a.nas);
        if (a.engine.getSession().getCreationTime() < a.startedAt) {
            counts.increment(Counter.HANDSHAKES_RESUMED);
        }
        if (a.restart) { // the peer finished a handshake from this address: it is the association now
            a.restart = false;
            a.socket.restarting.remove(a.remote, a);
            Association before = a.socket.byAddress.get(a.remote);
            if (before != null) {
                close(before);
            }
            a.socket.byAddress.put(a.remote, a);
            counts.increment(Counter.RESTARTED);
        }
    }

    /** The handshake flight again, the timer doubled up to 8 times its first value (RFC 6347 §4.2.4.1). */
    private void retransmit(Association a) {
        long first = config.dtls().retransmit().toNanos();
        a.retransmitInterval = Math.min(a.retransmitInterval * 2, first * 8);
        a.nextRetransmit = now + a.retransmitInterval;
        counts.increment(Counter.RETRANSMISSIONS);
        try {
            EngineLoop.retransmit(a);
        } catch (IOException | RuntimeException e) {
            close(a);
        }
    }

    /**
     * A reply from a deciding agent for an association slot: sent if that association is still the same one.
     *
     * @param offset where the packet starts in {@code buffer}
     */
    void reply(int slot, int generation, DirectBuffer buffer, int offset, int length) {
        Association a = associations.get(slot);
        if (a == null || a.generation != generation || a.nas < 0) {
            counts.increment(Counter.REPLIES_STALE);
            return;
        }
        reply.clear();
        buffer.getBytes(offset, reply, length);
        reply.flip();
        counts.increment(Counter.REPLIES); // before sending: the NAS may read it first
        try {
            a.wrap(reply);
        } catch (IOException e) {
            close(a);
        }
    }

    /**
     * A CoA or Disconnect-Request to the first established association of a NAS; {@code false} if it has none.
     *
     * @param offset where the packet starts in {@code buffer}
     */
    boolean coa(int nas, DirectBuffer buffer, int offset, int length) {
        for (int i = 0; i < associations.used(); i++) {
            Association a = associations.get(i);
            if (a != null && a.nas == nas) {
                reply.clear();
                buffer.getBytes(offset, reply, length);
                reply.flip();
                try {
                    a.wrap(reply);
                    counts.increment(Counter.COA_SENT);
                } catch (IOException e) {
                    close(a);
                }
                return true;
            }
        }
        return false;
    }

    /** Handshakes that took too long, idle associations, and handshake flights due again. */
    void housekeeping(long time, long handshakeTimeout) {
        now = time;
        long idle = config.dtls().idleTimeout().toNanos();
        for (int i = 0; i < associations.used(); i++) {
            Association a = associations.get(i);
            if (a == null) {
                continue;
            }
            if ((a.nas < 0 && now - a.openedAt > handshakeTimeout) || (idle > 0 && now - a.lastActivity > idle)) {
                counts.increment(Counter.TIMED_OUT);
                close(a);
            } else if (!a.tasksPending
                    && now - a.nextRetransmit >= 0
                    && a.engine.getHandshakeStatus() != NOT_HANDSHAKING) {
                retransmit(a);
            }
        }
    }

    /** Closes the associations of entries a reload removed, moved or rebound (S4), on the agent's thread. */
    void closeEntries(ReloadCloses closing) {
        java.util.Set<Integer> indexes = closing.indexes();
        for (int i = 0; i < associations.used(); i++) {
            Association a = associations.get(i);
            if (a != null && a.nas >= 0 && indexes.contains(a.nas) && a.boundSerial < closing.serial()) {
                counts.increment(Counter.CLOSED_BY_RELOAD);
                close(a);
            }
        }
    }

    private void close(Association a) {
        if (!associations.close(a.index, a, a.generation, a.nas)) {
            return;
        }
        a.socket.byAddress.remove(a.remote, a);
        a.socket.restarting.remove(a.remote, a);
        counts.increment(Counter.CONNECTIONS_CLOSED);
        if (a.tasksPending) {
            return; // a handshake thread holds its engine's lock: closing it here would wait for that task (OCSP)
        }
        try {
            a.engine.closeOutbound();
            datagramOut.clear();
            a.engine.wrap(EngineLoop.EMPTY, datagramOut); // close_notify, best effort
            datagramOut.flip();
            if (datagramOut.hasRemaining()) {
                a.socket.channel.send(datagramOut, a.remote);
            }
        } catch (IOException | RuntimeException e) {
            // closing anyway
        }
    }

    long get(Counter counter) {
        return counts.get(counter);
    }

    EnumCounters<Counter> counters() {
        return counts;
    }

    int openAssociations() {
        return associations.open();
    }

    /** Closes every association (with a close_notify) and the socket. */
    void close() throws IOException {
        for (int i = 0; i < associations.used(); i++) {
            Association a = associations.get(i);
            if (a != null) {
                close(a);
            }
        }
        for (Socket s : sockets) {
            s.channel.close();
        }
    }
}

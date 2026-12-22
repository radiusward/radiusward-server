/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static io.radiusward.radius.codec.attributes.Ietf.USER_NAME;

import io.radiusward.radius.codec.DecodeStatus;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import org.agrona.BufferUtil;
import org.agrona.DirectBuffer;
import org.agrona.concurrent.Agent;
import org.agrona.concurrent.MessageHandler;
import org.agrona.concurrent.UnsafeBuffer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Owns the Access-Request socket (Phase 5): a non-blocking NIO {@link DatagramChannel} on one thread, like the
 * accounting {@link UdpAgent}. Per datagram: validate → NAS entry → Message-Authenticator (required by default and
 * with EAP) → reply cache (RFC 5080: a retransmission is answered with the same reply, or dropped while its original
 * is still being decided) → copy into a free {@link AccessSlots slot} and queue it for the {@link AccessWorker}s.
 * Replies come back through the done queue and leave from this socket. Access-Requests from RadSec connections
 * (ADR 0034) arrive from the {@link RadsecAgent} with their NAS entry and take the same path; their replies go back
 * to it. Never blocks and allocates nothing per
 * packet except the sender address the JDK creates: no free slot or a full queue means the request is dropped and
 * the NAS retransmits.
 */
final class AuthAgent implements Agent, Proxy.Replies {

    private static final Logger LOG = LogManager.getLogger(AuthAgent.class);
    private static final int RECEIVE_BATCH = 64;

    private final ServerConfig radiusServer;
    private final AuthConfig config;
    private final NasRegistry registry;
    private final AccessSlots slots;
    private final AuthStats stats;
    private final UdpAgent.NanoClock clock;
    private final long ttlNanos;

    private final UdpReceiver socket = new UdpReceiver("RADIUS Access-Requests");
    private final UnsafeBuffer received = socket.received();
    private final UdpReceiver.Datagrams datagramHandler = this::onDatagram;
    /** {@code default}'s socket, then one per further virtual server (ADR 0074). */
    private VirtualServerSockets sockets = VirtualServerSockets.only(socket, datagramHandler);

    private VirtualServerStats virtualServerStats;
    private final ByteBuffer sendBuffer = BufferUtil.allocateDirectAligned(RadiusPacket.MAX_LENGTH, 64);
    private final UnsafeBuffer sending = new UnsafeBuffer(sendBuffer);
    private final RadiusPacket packet = new RadiusPacket();
    private final RadiusAuthenticator authenticator = new RadiusAuthenticator();
    private final RequestVerifier verifier = new RequestVerifier(authenticator);
    private final io.radiusward.radius.codec.AccessResponses statusResponses =
            new io.radiusward.radius.codec.AccessResponses(new RadiusAuthenticator());
    private final ReplyCache cache;
    private final RadsecLink radsec;
    private Proxy proxy;
    /**
     * By virtual server (ADR 0074, V2b): {@code default}'s at 0, a virtual server's own, {@code default}'s again where
     * it has none, or {@code null} where it proxies nothing; {@code null} array: {@code default}'s for all.
     */
    private Proxy[] proxies;
    /** Each proxy once, to open, poll and close; read by the reports' threads too. */
    private volatile Proxy[] distinctProxies = new Proxy[0];

    /** The home servers drained for maintenance, by name (ADR 0079): applied to every proxy, a reload's new ones too. */
    private volatile java.util.Set<String> drained = java.util.Set.of();

    /** Drains the home servers named, resumes the others; any thread. */
    void drained(java.util.Set<String> names) {
        drained = java.util.Set.copyOf(names);
        for (Proxy p : distinctProxies) {
            applyDrained(p);
        }
        ProxySwap waiting = pendingSwap.get();
        if (waiting != null) {
            for (Proxy p : waiting.byIndex) {
                if (p != null) {
                    applyDrained(p);
                }
            }
        }
    }

    private void applyDrained(Proxy p) {
        java.util.Set<String> names = drained;
        for (HomeState h : p.homes()) {
            h.drained = names.contains(h.config.name());
        }
    }

    /** Proxies replaced by a reload (ADR 0078), handed over to the agent's thread; {@code null}: none waiting. */
    private final java.util.concurrent.atomic.AtomicReference<ProxySwap> pendingSwap =
            new java.util.concurrent.atomic.AtomicReference<>();

    /** Replaced proxies still answering their requests in flight. */
    private final ProxyRetirement retiring = new ProxyRetirement();

    /** {@code default}'s proxy and every virtual server's, as a reload built them; a class, as it holds an array. */
    private static final class ProxySwap {
        final Proxy defaults;
        final Proxy[] byIndex;

        ProxySwap(Proxy defaults, Proxy[] byIndex) {
            this.defaults = defaults;
            this.byIndex = byIndex;
        }
    }

    private final MessageHandler radsecHandler = this::onRadsec;
    private final MessageHandler tacacsHandler = this::onTacacs;
    private TacacsLink tacacs;

    private long now;

    AuthAgent(
            ServerConfig radiusServer,
            AuthConfig config,
            NasRegistry registry,
            AccessSlots slots,
            AuthStats stats,
            UdpAgent.NanoClock clock) {
        this(radiusServer, config, registry, slots, stats, clock, null);
    }

    /** @param radsec the link to the RadSec agent, {@code null} without RadSec */
    AuthAgent(
            ServerConfig radiusServer,
            AuthConfig config,
            NasRegistry registry,
            AccessSlots slots,
            AuthStats stats,
            UdpAgent.NanoClock clock,
            RadsecLink radsec) {
        this.radsec = radsec;
        this.radiusServer = radiusServer;
        this.config = config;
        this.registry = registry;
        this.slots = slots;
        this.stats = stats;
        this.clock = clock;
        this.ttlNanos = config.replyCacheTtl().toNanos();
        this.cache = new ReplyCache(config.replyCacheEntries());
        this.delayed = new int[slots.capacity];
        this.delayedUntil = new long[slots.capacity];
    }

    // ---- reject delay (ADR 0057) --------------------------------------------------------------------------------

    private volatile long rejectDelayNanos;
    /** Slots whose Access-Reject waits: a FIFO (the delay is the same for all), at most one entry per slot. */
    private final int[] delayed;

    private final long[] delayedUntil;
    private int delayedHead;
    private int delayedCount;

    /** {@code auth.reject.delay}: how long an Access-Reject decided here is held back; zero sends it at once. */
    void rejectDelay(java.time.Duration delay) {
        this.rejectDelayNanos = delay.toNanos();
    }

    /** By virtual server (ADR 0074, V2a); absent: {@code default}'s. Set before or while the agent runs. */
    private volatile long[] rejectDelayByVirtualServer;

    void rejectDelay(int index, java.time.Duration delay) {
        long[] next = rejectDelayByVirtualServer == null
                ? new long[Math.max(index + 1, VirtualServers.MAX)]
                : java.util.Arrays.copyOf(rejectDelayByVirtualServer, Math.max(index + 1, VirtualServers.MAX));
        if (rejectDelayByVirtualServer == null) {
            java.util.Arrays.fill(next, -1);
        }
        next[index] = delay.toNanos();
        this.rejectDelayByVirtualServer = next;
    }

    /**
     * The delay of a slot's reject: its virtual server's, else {@code default}'s. With different delays, the queue
     * stays in arrival order: a shorter delay behind a longer one waits for it, never less than its own.
     */
    private long rejectDelay(int slot) {
        long[] byVirtualServer = rejectDelayByVirtualServer;
        if (byVirtualServer != null) {
            int index = slots.virtualServer[slot];
            if (index > 0 && index < byVirtualServer.length && byVirtualServer[index] >= 0) {
                return byVirtualServer[index];
            }
        }
        return rejectDelayNanos;
    }

    private void done(int slot) {
        long delay = rejectDelay(slot);
        int length = slots.replyLength[slot];
        if (delay > 0 && length > 0 && (slots.replyViews[slot].getByte(0) & 0xFF) == RadiusCode.ACCESS_REJECT) {
            int tail = (delayedHead + delayedCount) % delayed.length;
            delayed[tail] = slot;
            delayedUntil[tail] = now + delay;
            delayedCount++;
            stats.increment(AuthStats.Counter.REJECTS_DELAYED);
            return; // the slot stays taken and the request in flight: retransmissions wait too
        }
        reply(slot);
    }

    private int releaseDelayed() {
        int work = 0;
        while (delayedCount > 0 && now - delayedUntil[delayedHead] >= 0) {
            reply(delayed[delayedHead]);
            delayedHead = (delayedHead + 1) % delayed.length;
            delayedCount--;
            work++;
        }
        return work;
    }

    /** Proxying of realms to home servers (ADR 0037); set before the agent starts. */
    void proxy(ProxyConfig config) {
        proxy(config, null);
    }

    void proxy(ProxyConfig config, io.radiusward.radius.dictionary.Dictionary dictionary) {
        this.proxy = new Proxy(config, this, config.requireMessageAuthenticator(), dictionary);
        this.distinctProxies = proxies == null ? new Proxy[] {proxy} : distinct();
    }

    /**
     * The virtual servers' own proxy settings (ADR 0074, V2b), by index; {@code null} where one uses {@code
     * default}'s. Set before the agent starts, after {@link #proxy} for {@code default}'s if it proxies.
     */
    void proxies(ProxyConfig[] byVirtualServer, io.radiusward.radius.dictionary.Dictionary dictionary) {
        Proxy[] by = new Proxy[byVirtualServer.length];
        by[0] = proxy;
        for (int i = 1; i < by.length; i++) {
            ProxyConfig own = byVirtualServer[i];
            by[i] = own == null
                    ? proxy
                    : own.enabled() ? new Proxy(own, this, own.requireMessageAuthenticator(), dictionary) : null;
        }
        this.proxies = by;
        this.distinctProxies = distinct();
    }

    private Proxy[] distinct() {
        java.util.List<Proxy> list = new java.util.ArrayList<>();
        if (proxy != null) {
            list.add(proxy);
        }
        if (proxies != null) {
            for (Proxy p : proxies) {
                if (p != null && list.stream().noneMatch(q -> q == p)) {
                    list.add(p);
                }
            }
        }
        return list.toArray(Proxy[]::new);
    }

    /**
     * Puts proxies built by a reload in use (ADR 0078): {@code defaults} is {@code default}'s ({@code null}: it proxies
     * nothing), {@code byIndex} every virtual server's ({@code null} entries proxy nothing). Taken by the agent's thread
     * at the top of its next round; the proxies no longer used keep answering their requests in flight, then close.
     * Each new proxy must be opened ({@link #open(Proxy)}) before.
     */
    void replaceProxies(Proxy defaults, Proxy[] byIndex) {
        if (defaults != null) {
            applyDrained(defaults);
        }
        for (Proxy p : byIndex) {
            if (p != null) {
                applyDrained(p); // a drained home server stays drained in a reload's new proxy
            }
        }
        ProxySwap next = new ProxySwap(defaults, byIndex.clone());
        ProxySwap untaken = pendingSwap.getAndSet(next);
        if (untaken != null) {
            // a reload before the agent took the previous one's proxies: those the new swap does not keep were
            // opened and never used; nothing else holds them
            closeUnused(untaken, next);
        }
    }

    private void closeUnused(ProxySwap untaken, ProxySwap next) {
        java.util.Set<Proxy> kept = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        kept.add(next.defaults);
        kept.addAll(java.util.Arrays.asList(next.byIndex));
        kept.addAll(java.util.Arrays.asList(distinctProxies)); // in use: the agent's own until its next round
        java.util.Set<Proxy> closed = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
        java.util.List<Proxy> theirs = new java.util.ArrayList<>(java.util.Arrays.asList(untaken.byIndex));
        theirs.add(untaken.defaults);
        for (Proxy p : theirs) {
            if (p != null && !kept.contains(p) && closed.add(p)) {
                p.close();
            }
        }
    }

    /**
     * The proxy {@code default} will use: a reload's that the agent has not taken yet, else the one in use. A reload
     * compares its settings with the last reload's, so it keeps these, not the ones the agent is still on.
     */
    Proxy nextProxy() {
        ProxySwap waiting = pendingSwap.get();
        return waiting != null ? waiting.defaults : proxy;
    }

    /** {@link #nextProxy()} for virtual server {@code index}. */
    Proxy nextProxy(int index) {
        ProxySwap waiting = pendingSwap.get();
        if (waiting == null) {
            return proxy(index);
        }
        return index >= waiting.byIndex.length ? waiting.defaults : waiting.byIndex[index];
    }

    /** Opens a proxy built by a reload: its socket on the server's listen address. Any thread. */
    void open(Proxy p) throws IOException {
        p.open(radiusServer.listenHost());
    }

    /** Proxies replaced and not yet closed; for tests. */
    int retiring() {
        return retiring.size();
    }

    /** For tests: the agent leaves a reload's proxies waiting, as if its next round had not come yet. */
    private volatile boolean swapsHeld;

    void holdSwaps(boolean hold) {
        swapsHeld = hold;
    }

    private int swapProxies() {
        if (swapsHeld) {
            return 0;
        }
        ProxySwap swap = pendingSwap.getAndSet(null);
        if (swap == null) {
            return 0;
        }
        Proxy[] before = distinctProxies;
        this.proxy = swap.defaults;
        this.proxies = swap.byIndex;
        this.distinctProxies = distinct();
        for (Proxy old : before) {
            if (java.util.Arrays.stream(distinctProxies).noneMatch(p -> p == old)) {
                ProxyConfig c = old.config();
                long grace = c.timeout().toNanos() * (c.retries() + 1L) + 1_000_000_000L;
                retiring.add(old, now, grace);
            }
        }
        return 1;
    }

    /** Polls the replaced proxies for their last answers; closes each once it has none waiting, or its time is up. */
    private int pollRetiring() throws IOException {
        return retiring.isEmpty() ? 0 : retiring.poll(now);
    }

    /** The proxy of virtual server {@code index}, {@code null} when it proxies nothing. */
    Proxy proxy(int index) {
        Proxy[] by = proxies;
        // a virtual server added by a reload has none of its own (refused otherwise): default's
        return by == null || index >= by.length ? proxy : by[index];
    }

    /** Every proxy once: {@code default}'s and the virtual servers' own. */
    Proxy[] proxies() {
        return distinctProxies;
    }

    Proxy proxy() {
        return proxy;
    }

    /** TACACS+ logins, decided as Access-Requests (ADR 0070); set before the agent starts. */
    void tacacs(TacacsLink link) {
        this.tacacs = link;
    }

    /**
     * The further virtual servers' authentication sockets (ADR 0074), before the agent starts: each decides with its
     * own NAS entries, and its replies leave from it.
     */
    void virtualServers(VirtualServers servers, VirtualServerStats counters) {
        this.virtualServerStats = counters;
        this.sockets = VirtualServerSockets.of(
                socket,
                datagramHandler,
                servers,
                "auth",
                VirtualServers.VirtualServer::authPort,
                (from, route, length) -> onPacket(from, null, route, length));
    }

    /** The virtual servers after a reload (V5a): their sockets change when the agent next receives. */
    void virtualServersChanged(VirtualServers servers) {
        sockets.plan(servers);
    }

    /** The sockets of every virtual server and their state, for {@code /state} and the API; any thread. */
    java.util.List<VirtualServerSockets.Port> ports() {
        return sockets.ports();
    }

    /** Closes a port a virtual server moved away from (V5a); done when the agent next receives. */
    void closePort(int virtualServer, int port) {
        sockets.close(virtualServer, port);
    }

    @Override
    public void onStart() {
        try {
            for (Proxy p : distinctProxies) {
                p.open(radiusServer.listenHost());
            }
            socket.open(radiusServer.listenHost(), config.port(), radiusServer.socketReceiveBuffer());
        } catch (IOException e) {
            throw new IllegalStateException(
                    "cannot bind RADIUS authentication socket " + radiusServer.listenHost() + ":" + config.port(), e);
        }
        sockets.openOthers(radiusServer.socketReceiveBuffer());
        stats.bound(true);
    }

    /** The authentication port of virtual server {@code index} actually bound; -1 before the agent started. */
    int localPort(int index) {
        return sockets.localPort(index);
    }

    /** Port actually bound (useful when configured as 0). */
    int localPort() {
        return socket.localPort();
    }

    @Override
    public int doWork() throws IOException {
        now = clock.nanoTime();
        int work = swapProxies(); // a reload's new proxies first, so no request goes to a replaced one (ADR 0078)
        work += sockets.receive(RECEIVE_BATCH);
        if (radsec != null) {
            // a stream's request waits in the ring while every slot is taken: the RadSec agent then stops reading that
            // connection and TCP holds the NAS back, so nothing is dropped as busy (a datagram is: the NAS resends it)
            int room = Math.min(RECEIVE_BATCH, slots.capacity - slots.inUse());
            if (room > 0) {
                work += radsec.toAuth.read(radsecHandler, room);
            }
        }
        if (tacacs != null) {
            int room = Math.min(RECEIVE_BATCH, slots.capacity - slots.inUse()); // waits in the ring, as RadSec's
            if (room > 0) {
                work += tacacs.toAuth.read(tacacsHandler, room);
            }
        }
        Proxy[] polled = distinctProxies;
        for (int i = 0; i < polled.length; i++) {
            work += polled[i].poll(now);
        }
        work += pollRetiring();
        for (Integer id = slots.done.poll(); id != null; id = slots.done.poll()) {
            done(id);
            work++;
        }
        work += releaseDelayed();
        stats.inFlight(slots.inUse());
        stats.cached(cache.size());
        return work;
    }

    private void onDatagram(InetSocketAddress from, int length) {
        onPacket(from, null, RadsecLink.UDP, length);
    }

    /** A request from a RadSec connection: copied into the receive buffer and decided like a datagram. */
    private void onRadsec(int msgTypeId, DirectBuffer buffer, int index, int length) {
        NasClient nas = radsec.clients[buffer.getInt(index + 8)];
        if (nas == null) {
            return; // its entry was removed by a reload while the request waited: its connection is closing (S4)
        }
        int packetLength = socket.copyRadsec(buffer, index, length);
        onPacket(null, nas, buffer.getLong(index), packetLength);
    }

    /** A TACACS+ login as an Access-Request (ADR 0070): decided like one from RadSec, answered on its route. */
    private void onTacacs(int msgTypeId, DirectBuffer buffer, int index, int length) {
        NasClient nas = tacacs.clients[buffer.getInt(index + 8)];
        if (nas == null) {
            return; // its device was removed by a reload while the login waited: its connection is closing (S4b)
        }
        int packetLength = socket.copyRadsec(buffer, index, length);
        onPacket(null, nas, buffer.getLong(index), packetLength);
    }

    /**
     * @param from the sender of a datagram, {@code null} for RadSec
     * @param radsecNas the NAS entry of a RadSec connection, {@code null} for a datagram (looked up by address)
     * @param route {@link RadsecLink#UDP} or the RadSec connection
     */
    private void onPacket(InetSocketAddress from, NasClient radsecNas, long route, int length) {
        stats.increment(AuthStats.Counter.RECEIVED);
        if (packet.wrap(received, 0, length) != DecodeStatus.OK) {
            stats.increment(AuthStats.Counter.MALFORMED);
            return;
        }
        int virtualServer =
                radsecNas != null ? registry.virtualServerOf(radsecNas) : sockets.virtualServer(route); // V5b
        NasClient nas = radsecNas != null ? radsecNas : registry.lookup(virtualServer, from.getAddress());
        if (radsecNas == null && nas != null && !nas.udp()) {
            nas = null; // nas.<name>.udp = false: over UDP it is as an unknown address
        }
        if (virtualServerStats != null) {
            virtualServerStats.access(virtualServer, nas == null);
            NasActivity activity = virtualServerStats.nas();
            long now = System.currentTimeMillis();
            if (nas != null) {
                activity.request(nas, from == null ? null : from.getAddress(), false, now);
            } else if (from != null) {
                activity.unknown(
                        activity.accessSenders(), from.getAddress(), virtualServer, NasActivity.ACCESS, packet, now);
            }
        }
        if (packet.code() == RadiusCode.STATUS_SERVER) {
            statusServer(nas, from, route);
            return;
        }
        if (packet.code() != RadiusCode.ACCESS_REQUEST) {
            stats.increment(AuthStats.Counter.NOT_ACCESS_REQUEST);
            return;
        }
        if (nas == null) {
            stats.increment(AuthStats.Counter.UNKNOWN_NAS);
            return;
        }
        nas = verifier.verify(RequestVerifier.KIND_ACCESS, packet, nas); // its previous secret too (V2c)
        if (!verified(verifier.verdict())) {
            return;
        }
        if (virtualServerStats != null && nas.identifiesByMac()) { // verified: its device is listed (ADR 0077)
            NasDevices devices = virtualServerStats.nas().devices();
            long mac = DeviceIdentity.mac(packet);
            devices.request(
                    nas,
                    mac,
                    from == null ? null : from.getAddress(),
                    false,
                    verifier.usedPrevious(),
                    System.currentTimeMillis());
            if (devices.refuses(nas, mac, registry.refusesUnknownDevices(nas))) { // blocked, or not registered
                devices.refused(nas, mac);
                stats.increment(AuthStats.Counter.DEVICE_REFUSED);
                return; // as an unknown address: no answer (RFC 2865)
            }
        }

        long key = ResponseCache.requestKey(from, route, packet, received);
        int cached = cache.lookup(key, now);
        if (cached == ReplyCache.IN_FLIGHT) {
            stats.increment(AuthStats.Counter.RETRANSMIT_IN_FLIGHT);
            return;
        }
        if (cached >= 0) {
            stats.increment(AuthStats.Counter.CACHE_HITS);
            int replyLength = cache.copy(cached, sending, 0);
            send(sendBuffer, sending, replyLength, from, route);
            return;
        }

        Proxy realms = proxy(virtualServer); // its own realms, default's, or none (ADR 0074, V2b)
        boolean unknownRealm = false;
        if (realms != null) {
            int at = packet.findAttribute(USER_NAME); // a proxied realm goes to its home servers (ADR 0037)
            ProxyConfig.Realm realm =
                    at < 0 ? null : realms.config().realmOf(received, packet.valueOffset(at), packet.valueLength(at));
            unknownRealm = realm == null
                    && at >= 0
                    && realms.config().refuses(received, packet.valueOffset(at), packet.valueLength(at));
            if (realm != null) {
                int taken = realms.offer(packet, realm, nas, from, route, key, now);
                if (taken == Proxy.TAKEN) {
                    cache.markInFlight(key);
                    stats.increment(AuthStats.Counter.PROXIED);
                } else {
                    stats.increment(AuthStats.Counter.BUSY);
                }
                return;
            }
        }
        int slot = slots.allocate();
        if (slot < 0) {
            stats.increment(AuthStats.Counter.BUSY);
            return;
        }
        slots.requests.putBytes(AccessSlots.requestOffset(slot), received, 0, packet.length());
        slots.requestLength[slot] = packet.length();
        slots.source[slot] = from;
        slots.route[slot] = route;
        slots.virtualServer[slot] = virtualServer; // the worker's stores, keys and log (ADR 0074)
        slots.unknownRealm[slot] = unknownRealm;
        slots.nas[slot] = nas;
        slots.cacheKey[slot] = key;
        if (!slots.work.offer(slots.ids[slot])) {
            slots.release(slot);
            stats.increment(AuthStats.Counter.BUSY);
            return;
        }
        cache.markInFlight(key);
    }

    private void reply(int slot) {
        int length = slots.replyLength[slot];
        long key = slots.cacheKey[slot];
        if (length > 0) {
            send(slots.replies[slot], slots.replyViews[slot], length, slots.source[slot], slots.route[slot]);
            cache.put(key, slots.replyViews[slot], 0, length, now + ttlNanos);
        } else {
            cache.clearInFlight(key); // not answered: a retransmission is decided again
        }
        slots.release(slot);
    }

    /**
     * Status-Server on the authentication port (RFC 5997): an Access-Accept without attributes when a valid
     * Message-Authenticator proves the NAS; otherwise silence. Answered on this thread, never cached.
     */
    private void statusServer(NasClient nas, InetSocketAddress from, long route) {
        if (nas == null) {
            stats.increment(AuthStats.Counter.UNKNOWN_NAS);
            return;
        }
        nas = verifier.verify(RequestVerifier.KIND_STATUS_SERVER, packet, nas);
        if (!verified(verifier.verdict())) {
            return;
        }
        stats.increment(AuthStats.Counter.STATUS_SERVER);
        int length = statusResponses.encode(packet, RadiusCode.ACCESS_ACCEPT, received, 0, 0, sending, 0, nas.secret());
        send(sendBuffer, sending, length, from, route);
    }

    /** Whether the verdict lets the request on; if not, it is counted as missing or failed. */
    private boolean verified(int verdict) {
        switch (RequestVerifier.status(verdict)) {
            case RequestVerifier.OK -> {
                return true;
            }
            case RequestVerifier.MESSAGE_AUTHENTICATOR_MISSING ->
                stats.increment(AuthStats.Counter.MESSAGE_AUTHENTICATOR_MISSING);
            default -> stats.increment(AuthStats.Counter.MESSAGE_AUTHENTICATOR_FAILED);
        }
        return false;
    }

    /** From this socket, or back to the RadSec connection or TACACS+ session the request came from. */
    private void send(ByteBuffer buffer, UnsafeBuffer view, int length, InetSocketAddress to, long route) {
        if (TacacsLink.tacacs(route)) {
            stats.increment(
                    tacacs != null && RadsecLink.reply(tacacs.fromAuth, route, view, 0, length)
                            ? AuthStats.Counter.RESPONSES_SENT
                            : AuthStats.Counter.SEND_FAILED);
            return;
        }
        stats.increment(
                RadsecLink.sendReply(
                                radsec == null ? null : radsec.fromAuth,
                                sockets.channel(route),
                                buffer,
                                view,
                                length,
                                to,
                                route)
                        ? AuthStats.Counter.RESPONSES_SENT
                        : AuthStats.Counter.SEND_FAILED);
    }

    /** A home server's answer, signed for the NAS (ADR 0037): sent and cached like a worker's reply. */
    @Override
    public void reply(ByteBuffer buffer, UnsafeBuffer view, int length, InetSocketAddress to, long route, long key) {
        send(buffer, view, length, to, route);
        cache.put(key, view, 0, length, now + ttlNanos);
    }

    /** No answer from the home servers: the NAS's retransmission is proxied again. */
    @Override
    public void drop(long key) {
        cache.clearInFlight(key);
    }

    @Override
    public void onClose() {
        for (Proxy p : distinctProxies) {
            p.close();
        }
        retiring.closeAll();
        ProxySwap waiting = pendingSwap.getAndSet(null); // built by a reload the agent never took: closed with it
        if (waiting != null) {
            if (waiting.defaults != null) {
                waiting.defaults.close();
            }
            for (Proxy p : waiting.byIndex) {
                if (p != null) {
                    p.close();
                }
            }
        }
        stats.bound(false);
        sockets.close();
    }

    @Override
    public String roleName() {
        return "auth-agent";
    }
}

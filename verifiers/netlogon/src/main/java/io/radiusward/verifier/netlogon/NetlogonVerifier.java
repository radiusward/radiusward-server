/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.verifier.netlogon;

import io.radiusward.auth.CredentialVerifier;
import io.radiusward.auth.Md4;
import io.radiusward.auth.StoreContext;
import io.radiusward.auth.StoreUnavailableException;
import java.io.IOException;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Checks MS-CHAPv1/v2 and PAP credentials against Active Directory over Netlogon ({@code auth.verifier.<name>.type =
 * netlogon}, ADR 0025): a bounded pool of connections over the one secure channel of the workstation trust account
 * ({@link SecureChannels}), and a network logon per request. PAP becomes a network logon too: an NT response to a random
 * challenge.
 *
 * <p>Account problems (wrong password, disabled, locked, expired) are rejections; anything else — a domain controller
 * that cannot be reached, a channel it no longer accepts — is retried on a fresh connection, then a fresh channel, and
 * then reported as unavailable, never as an answer.
 *
 * <p>Another RADIUS server with the same computer account takes the channel over when it authenticates: the domain
 * controller goes on accepting logons over ours but returns a user session key made for theirs, and MS-CHAPv2 clients
 * refuse the answer. A logon of the computer account itself, whose key is known, tells; it is made every {@link
 * #CHECK_NANOS} and, once the channel was taken, after every MS-CHAP logon for {@link #TAKEN_NANOS}.
 */
final class NetlogonVerifier implements CredentialVerifier {

    private static final Logger LOG = LogManager.getLogger(NetlogonVerifier.class);

    /** Statuses that are an answer about the user, not about the channel. */
    static final Set<Long> REJECTIONS = Set.of(
            NetlogonException.STATUS_WRONG_PASSWORD,
            NetlogonException.STATUS_NO_SUCH_USER,
            NetlogonException.STATUS_LOGON_FAILURE,
            NetlogonException.STATUS_ACCOUNT_DISABLED,
            0xC000006EL, // STATUS_ACCOUNT_RESTRICTION
            0xC000006FL, // STATUS_INVALID_LOGON_HOURS
            0xC0000070L, // STATUS_INVALID_WORKSTATION
            0xC0000071L, // STATUS_PASSWORD_EXPIRED
            0xC0000193L, // STATUS_ACCOUNT_EXPIRED
            0xC0000224L, // STATUS_PASSWORD_MUST_CHANGE
            0xC0000234L, // STATUS_ACCOUNT_LOCKED_OUT
            0xC0000413L); // STATUS_AUTHENTICATION_FIREWALL_FAILED

    static final long CHECK_NANOS = TimeUnit.SECONDS.toNanos(10);
    static final long TAKEN_NANOS = TimeUnit.MINUTES.toNanos(10);

    /** Failures of one check before it is given up; two of them timeouts are enough. */
    private static final int MAX_FAILURES = 3;

    /** How often one check may lose its channel to another server before it is given up. */
    private static final int MAX_TAKEN = 6;

    /** The computer account may not log on: rules of the domain, which do not change by asking again. */
    private static final Set<Long> OWN_LOGON_REFUSED = Set.of(
            0xC000006EL, // STATUS_ACCOUNT_RESTRICTION
            0xC0000070L, // STATUS_INVALID_WORKSTATION
            0xC0000199L, // STATUS_NOLOGON_WORKSTATION_TRUST_ACCOUNT
            0xC0000413L); // STATUS_AUTHENTICATION_FIREWALL_FAILED

    private final NetlogonSettings settings;
    private final SecureChannels channels;
    private final byte[] machineNtHash;
    private final Semaphore permits;
    private final ArrayBlockingQueue<NetlogonClient> idle;
    private final ConcurrentHashMap<String, Integer> ports = new ConcurrentHashMap<>();
    private final DomainControllers controllers;
    private final AtomicLong accepted = new AtomicLong();
    private final AtomicLong rejected = new AtomicLong();
    private final AtomicLong unavailable = new AtomicLong();
    private final AtomicLong channelsOpened = new AtomicLong();
    private final AtomicLong connectionsOpened = new AtomicLong();
    private final AtomicLong channelsTaken = new AtomicLong();
    private final AtomicLong serverFailures = new AtomicLong();
    private final AtomicLong nextCheck = new AtomicLong(System.nanoTime());
    /** Until then (nanoTime) every MS-CHAP logon is checked; only read when {@link #wasTaken}. */
    private volatile long takenUntil;

    private volatile boolean wasTaken;
    private volatile boolean checkable = true;
    private final SecureRandom random = new SecureRandom();
    private volatile boolean closed;

    NetlogonVerifier(StoreContext context) {
        this(context, SecureChannels.SHARED);
    }

    /** With its own channels, as another process has them (tests). */
    NetlogonVerifier(StoreContext context, SecureChannels channels) {
        this.channels = channels;
        this.settings = NetlogonSettings.from(context);
        this.machineNtHash = NetlogonCrypto.ntHash(settings.machinePassword());
        this.permits = new Semaphore(settings.connections());
        this.idle = new ArrayBlockingQueue<>(settings.connections());
        this.controllers = DomainControllers.of(settings);
    }

    @Override
    public Result verifyMsChap(String userName, byte[] challenge, byte[] ntResponse, boolean v2)
            throws StoreUnavailableException {
        return logon(userName, challenge, ntResponse, null);
    }

    @Override
    public Result verifyPassword(String userName, byte[] password) throws StoreUnavailableException {
        String text = utf8(password);
        if (text == null || text.isEmpty()) {
            return Result.REJECTED;
        }
        byte[] challenge = new byte[8];
        random.nextBytes(challenge);
        byte[] ntHash = NetlogonCrypto.ntHash(text);
        try {
            Result r = logon(userName, challenge, NtResponse.of(challenge, ntHash), ntHash);
            return r.accepted() ? Result.accepted(null) : r;
        } finally {
            Arrays.fill(ntHash, (byte) 0);
        }
    }

    /**
     * @param ntHash the hash of a PAP password, which needs no user session key and tells whether the one returned was
     *     made for our channel; {@code null} for MS-CHAP, whose key must be right
     */
    private Result logon(String userName, byte[] challenge, byte[] ntResponse, byte[] ntHash)
            throws StoreUnavailableException {
        String[] account = account(userName);
        String last = "no answer";
        int failures = 0;
        int taken = 0;
        while (failures < MAX_FAILURES && taken < MAX_TAKEN) {
            NetlogonClient client = borrow(failures > 0);
            boolean broken = true;
            try {
                NetlogonClient.Logon logon =
                        client.samLogon(settings.serverName(), account[0], account[1], challenge, ntResponse);
                if (logon.status() == 0) {
                    boolean ours = ntHash == null ? keyIsOurs(client) : madeWith(ntHash, logon);
                    broken = !ours;
                    if (!ours) {
                        taken(client);
                    }
                    if (ours || ntHash != null) {
                        accepted.incrementAndGet();
                        return Result.accepted(logon.userSessionKey());
                    }
                    taken++;
                    last =
                            "the secure channel was taken over again and again: another client uses the computer account "
                                    + settings.machineAccount();
                    continue;
                }
                if (REJECTIONS.contains(logon.status())) {
                    broken = false;
                    rejected.incrementAndGet();
                    return Result.REJECTED;
                }
                // the channel is no longer good (e.g. the domain controller was restarted): authenticate again
                client.channel().retire();
                failures++;
                last = new NetlogonException(logon.status(), "NetrLogonSamLogonEx").getMessage();
            } catch (IOException e) {
                // an idle connection the other side has closed says nothing about the channel; a second failure does
                boolean timeout = e instanceof SocketTimeoutException;
                if (timeout || failures > 0) {
                    client.channel().retire();
                }
                failures += timeout && failures > 0 ? MAX_FAILURES : 1;
                last = e.getMessage();
            } finally {
                release(client, broken);
            }
        }
        unavailable.incrementAndGet();
        throw new StoreUnavailableException("netlogon verifier " + settings.name() + ": " + last);
    }

    private static boolean madeWith(byte[] ntHash, NetlogonClient.Logon logon) {
        return MessageDigest.isEqual(Md4.digest(ntHash), logon.userSessionKey());
    }

    /**
     * Whether the user session key just returned over {@code client} was made for its channel. A channel once taken over
     * stays so: a good check now holds for the logon before it.
     */
    private boolean keyIsOurs(NetlogonClient client) throws IOException {
        if (client.channel().retired()) {
            return false; // a colleague found out, or authenticated again meanwhile
        }
        if (!checkDue()) {
            return true;
        }
        byte[] challenge = new byte[8];
        random.nextBytes(challenge);
        NetlogonClient.Logon own = client.samLogon(
                settings.serverName(),
                settings.domain(),
                settings.machineAccount(),
                challenge,
                NtResponse.of(challenge, machineNtHash));
        if (own.status() != 0) {
            if (OWN_LOGON_REFUSED.contains(own.status()) && checkable) {
                checkable = false;
                LOG.info(
                        "netlogon verifier {}: the domain controller refuses a logon of the computer account {} itself:"
                                + " another client using the account would not be noticed",
                        settings.name(),
                        settings.machineAccount());
            }
            return true; // it tells nothing about the key
        }
        return madeWith(machineNtHash, own) && !client.channel().retired();
    }

    private boolean checkDue() {
        if (!checkable) {
            return false;
        }
        long now = System.nanoTime();
        if (wasTaken) {
            if (takenUntil - now > 0) {
                return true;
            }
            wasTaken = false;
        }
        long next = nextCheck.get();
        return now - next >= 0 && nextCheck.compareAndSet(next, now + CHECK_NANOS);
    }

    /** Another client authenticated our computer name: say so once, and look closely for a while. */
    private void taken(NetlogonClient client) {
        if (client.channel().retired()) {
            return; // our own renewal, or already noticed
        }
        client.channel().retire();
        channelsTaken.incrementAndGet();
        boolean known = wasTaken;
        takenUntil = System.nanoTime() + TAKEN_NANOS;
        wasTaken = true;
        if (!known) {
            LOG.warn(
                    "netlogon verifier {}: another client uses the computer account {} and took the secure channel over;"
                            + " logins go on, slower: give each RADIUS server a computer account of its own",
                    settings.name(),
                    settings.machineAccount());
        }
    }

    /** {@code DOMAIN}&#92;{@code user}, {@code user@realm} (the default domain) or {@code user} (the default domain). */
    String[] account(String userName) {
        int slash = userName.indexOf('\\');
        if (slash > 0) {
            return new String[] {userName.substring(0, slash), userName.substring(slash + 1)};
        }
        int at = userName.lastIndexOf('@');
        if (at > 0 && settings.stripRealm()) {
            return new String[] {settings.domain(), userName.substring(0, at)};
        }
        return new String[] {settings.domain(), userName};
    }

    /** A connection over the current channel; {@code fresh}: not an idle one, after one of them failed. */
    private NetlogonClient borrow(boolean fresh) throws StoreUnavailableException {
        if (closed) {
            throw new StoreUnavailableException("netlogon verifier " + settings.name() + " closed");
        }
        try {
            if (!permits.tryAcquire(settings.timeout().toMillis(), TimeUnit.MILLISECONDS)) {
                throw new StoreUnavailableException("netlogon verifier " + settings.name() + ": no channel free");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new StoreUnavailableException("interrupted");
        }
        NetlogonClient client;
        while ((client = idle.poll()) != null) {
            if (!fresh && !client.channel().retired()) {
                return client;
            }
            client.close();
        }
        try {
            return open();
        } catch (StoreUnavailableException e) {
            permits.release();
            unavailable.incrementAndGet();
            throw e;
        }
    }

    /** A new connection to the first domain controller that accepts the machine account. */
    private NetlogonClient open() throws StoreUnavailableException {
        String reasons = "";
        List<String> servers = controllers.current();
        if (servers.isEmpty()) {
            reasons = " none known (DNS: _ldap._tcp.dc._msdcs." + settings.dnsDomain() + ")";
        }
        for (String server : servers) {
            try {
                NetlogonClient client = connect(new InetSocketAddress(server, port(server)));
                connectionsOpened.incrementAndGet();
                return client;
            } catch (IOException e) {
                ports.remove(server); // the port may have changed with a restart
                serverFailures.incrementAndGet();
                reasons += " " + server + ": " + e.getMessage() + ";";
                LOG.debug("netlogon verifier {}: {} failed: {}", settings.name(), server, e.getMessage());
            }
        }
        controllers.failed();
        throw new StoreUnavailableException("netlogon verifier " + settings.name() + ": no domain controller"
                + " accepted the secure channel:" + reasons);
    }

    /** A connection over the channel in use; authenticates when there is none, or the domain controller forgot it. */
    private NetlogonClient connect(InetSocketAddress netlogon) throws IOException {
        SecureChannels.Id id = new SecureChannels.Id(netlogon, settings.machineName(), ByteBuffer.wrap(machineNtHash));
        for (int attempt = 0; ; attempt++) {
            SecureChannels.Channel channel = channels.get(id, settings.timeout(), () -> {
                SecureChannels.Channel c = NetlogonClient.authenticate(
                        netlogon,
                        settings.timeout(),
                        settings.serverName(),
                        settings.machineAccount(),
                        settings.machineName(),
                        machineNtHash);
                channelsOpened.incrementAndGet();
                return c;
            });
            try {
                return new NetlogonClient(
                        netlogon, settings.timeout(), channel, settings.domain(), settings.machineName());
            } catch (SocketTimeoutException | ConnectException e) {
                throw e; // the domain controller is not there; its channel may still be good
            } catch (IOException e) {
                channel.retire(); // restarted, or another client authenticated between our two steps
                if (attempt == 2) {
                    throw e;
                }
            }
        }
    }

    private int port(String server) throws IOException {
        if (settings.netlogonPort() > 0) {
            return settings.netlogonPort();
        }
        Integer known = ports.get(server);
        if (known != null) {
            return known;
        }
        int port = EndpointMapper.port(
                new InetSocketAddress(server, settings.endpointMapperPort()),
                NetlogonClient.NETLOGON,
                1,
                0,
                settings.timeout());
        ports.put(server, port);
        return port;
    }

    private void release(NetlogonClient client, boolean broken) {
        if (broken || closed || client.channel().retired() || !idle.offer(client)) {
            client.close();
        }
        permits.release();
    }

    private static String utf8(byte[] password) {
        try {
            return StandardCharsets.UTF_8
                    .newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(password))
                    .toString();
        } catch (CharacterCodingException e) {
            return null;
        }
    }

    List<String> servers() {
        return controllers.current();
    }

    @Override
    public java.util.Map<String, Long> counters() {
        return java.util.Map.of(
                "accepted", accepted.get(),
                "rejected", rejected.get(),
                "unavailable", unavailable.get(),
                "channels_opened", channelsOpened.get(),
                "channels_taken", channelsTaken.get(),
                "connections_opened", connectionsOpened.get(),
                "server_failures", serverFailures.get());
    }

    @Override
    public void close() {
        closed = true;
        NetlogonClient c;
        while ((c = idle.poll()) != null) {
            c.close();
        }
    }
}

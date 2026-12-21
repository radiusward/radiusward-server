/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;
import io.qameta.allure.Link;
import io.radiusward.protocol.AccountingCommandDecoder;
import io.radiusward.protocol.AccountingCommittedEncoder;
import io.radiusward.protocol.MessageHeaderDecoder;
import io.radiusward.protocol.MessageHeaderEncoder;
import io.radiusward.protocol.Outcome;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacketEncoder;
import java.lang.management.ManagementFactory;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.channels.SocketChannel;
import java.time.Duration;
import org.agrona.concurrent.MessageHandler;
import org.agrona.concurrent.UnsafeBuffer;
import org.agrona.concurrent.ringbuffer.OneToOneRingBuffer;
import org.junit.jupiter.api.Test;

/**
 * The RADIUS server's per-packet path — receive, validate, authenticate, cache, extract, keys, submit, commit,
 * build and send the response — must not allocate. One sender, so the JDK reuses its cached sender address
 * (with many NAS the JDK allocates ~80 bytes per sender change; documented in ADR 0011).
 */
@Epic("Accounting")
@Feature("No allocation per packet")
@Link(
        name = "ADR 0011",
        url = "https://github.com/radiusward/radiusward-server/blob/main/docs/adr/0011-gateway-pipeline.md")
class ServerAllocationIT {

    private static final com.sun.management.ThreadMXBean THREADS =
            (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
    private static final int PACKETS = 100_000;

    @Test
    void receiveSubmitCommitRespondDoesNotAllocate() throws Exception {
        measure(UdpAgentTest.registry(NasClient.MessageAuthenticatorPolicy.OPTIONAL), false);
    }

    /** Devices behind NAT (ADR 0019): identity lookup, MAC normalisation and the longer keys stay allocation-free. */
    @Test
    void deviceIdentityDoesNotAllocate() throws Exception {
        measure(UdpAgentTest.natRegistry(), true);
    }

    /** The devices behind a catch-all listed by MAC (ADR 0077): counted per device without allocating. */
    @Test
    void devicesBehindAnEntryAreListedWithoutAllocating() throws Exception {
        VirtualServers defaults =
                VirtualServers.from(io.radiusward.common.config.Config.of(java.util.Map.of()), "127.0.0.1", 0, 0);
        java.util.List<NasDevices.Registration> registered = new java.util.ArrayList<>();
        for (int i = 0; i < 50; i++) { // every device registered, one more blocked: each request is checked (D2)
            registered.add(new NasDevices.Registration(
                    "cloud", String.format("aabbccddee%02x", i), "ap-" + i, "registered", null, "test"));
        }
        registered.add(new NasDevices.Registration("cloud", "0123456789ab", "", "blocked", null, "test"));
        VirtualServerStats counted = measure(
                UdpAgentTest.natRegistry(),
                true,
                defaults,
                s -> s.nas().devices().registrations(registered));
        assertThat(counted.nas().devices().rows(1))
                .as("the 50 MACs of the packets, each listed once")
                .hasSize(50)
                .allSatisfy(r -> assertThat(r.accounting()).isEqualTo(2L * PACKETS / 50));
    }

    /** On a virtual server's own socket (ADR 0074): its NAS look-up, counters and reply socket stay allocation-free. */
    @Test
    void aVirtualServersSocketDoesNotAllocate() throws Exception {
        io.radiusward.common.config.Config settings = io.radiusward.common.config.Config.of(java.util.Map.of(
                "virtual-server.harbour.accounting.port", "0",
                "nas.hotel.address", "127.0.0.1",
                "nas.hotel.secret", new String(UdpAgentTest.SECRET, java.nio.charset.StandardCharsets.US_ASCII),
                "nas.hotel.virtual-server", "harbour"));
        measure(NasRegistry.configured(settings), false, VirtualServers.from(settings, "127.0.0.1", 0, -1));
    }

    /**
     * Accounting from an address that is no NAS entry of the virtual server (ADR 0075): refused, and the sender kept in
     * the receiving thread's fixed table with its NAS-Identifier, without allocating.
     */
    @Test
    void unknownSendersAreKeptWithoutAllocating() throws Exception {
        io.radiusward.common.config.Config settings = io.radiusward.common.config.Config.of(java.util.Map.of(
                "virtual-server.harbour.accounting.port", "0",
                "nas.elsewhere.address", "10.9.9.9",
                "nas.elsewhere.secret", "s",
                "nas.elsewhere.virtual-server", "harbour"));
        VirtualServers virtualServers = VirtualServers.from(settings, "127.0.0.1", 0, -1);
        VirtualServerStats counters = new VirtualServerStats(virtualServers.size());
        ServerStats stats = new ServerStats();
        UdpAgent agent = new UdpAgent(
                UdpAgentTest.config(Duration.ZERO, 1024),
                NasRegistry.configured(settings),
                UdpAgentTest.FORMATS,
                UdpAgentTest.ring(),
                UdpAgentTest.ring(),
                stats,
                () -> 1_000_000_000L);
        agent.virtualServers(virtualServers, counters, new VirtualServerDirectory(virtualServers));
        agent.onStart();
        try (DatagramChannel client = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0))) {
            client.connect(new InetSocketAddress("127.0.0.1", agent.localPort(virtualServers.size() - 1)));
            ByteBuffer[] packets = buildPackets(2 * PACKETS, false);
            sendUnknown(agent, client, packets, 0, PACKETS, stats); // warm-up
            long before = THREADS.getCurrentThreadAllocatedBytes();
            sendUnknown(agent, client, packets, PACKETS, PACKETS, stats);
            long allocated = THREADS.getCurrentThreadAllocatedBytes() - before;
            assertThat(stats.get(ServerStats.Counter.UNKNOWN_NAS)).isEqualTo(2L * PACKETS);
            assertThat(counters.nas().unknown(i -> "harbour"))
                    .singleElement()
                    .satisfies(u -> assertThat(u.requests()).isEqualTo(2L * PACKETS));
            assertThat(allocated)
                    .as(
                            "bytes allocated for %d unknown packets (%.3f per packet)",
                            PACKETS, (double) allocated / PACKETS)
                    .isLessThan(64 * 1024);
        } finally {
            agent.onClose();
        }
    }

    private static void sendUnknown(
            UdpAgent agent, DatagramChannel client, ByteBuffer[] packets, int from, int count, ServerStats stats)
            throws Exception {
        for (int i = from; i < from + count; i++) {
            packets[i].clear();
            client.write(packets[i]);
            long target = i + 1L;
            for (int spin = 0; stats.get(ServerStats.Counter.UNKNOWN_NAS) < target && spin < 1_000_000; spin++) {
                agent.doWork();
            }
        }
    }

    /** Packets that come with a NAS entry's previous secret (ADR 0074, V2c): the second check stays allocation-free. */
    @Test
    void aPreviousSecretDoesNotAllocate() throws Exception {
        measure(UdpAgentTest.rotatedRegistry(System.currentTimeMillis() + 3_600_000), false);
    }

    private static void measure(NasRegistry registry, boolean devices) throws Exception {
        measure(registry, devices, (VirtualServers) null);
    }

    /** @param virtualServers {@code null}: {@code default} only; else the packets go to the last one's socket */
    private static VirtualServerStats measure(NasRegistry registry, boolean devices, VirtualServers virtualServers)
            throws Exception {
        return measure(registry, devices, virtualServers, s -> {});
    }

    private static VirtualServerStats measure(
            NasRegistry registry,
            boolean devices,
            VirtualServers virtualServers,
            java.util.function.Consumer<VirtualServerStats> prepare)
            throws Exception {
        long[] clock = {1_000_000_000L};
        ServerStats stats = new ServerStats();
        OneToOneRingBuffer toCluster = UdpAgentTest.ring();
        OneToOneRingBuffer fromCluster = UdpAgentTest.ring();
        UdpAgent agent = new UdpAgent(
                UdpAgentTest.config(Duration.ZERO, 1024),
                registry,
                UdpAgentTest.FORMATS,
                toCluster,
                fromCluster,
                stats,
                () -> clock[0]);
        VirtualServerStats counters = virtualServers == null ? null : new VirtualServerStats(virtualServers.size());
        if (virtualServers != null) {
            prepare.accept(counters);
            agent.virtualServers(virtualServers, counters, new VirtualServerDirectory(virtualServers));
        }
        agent.onStart();
        try (DatagramChannel client = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0))) {
            client.configureBlocking(false);
            client.connect(new InetSocketAddress(
                    "127.0.0.1",
                    virtualServers == null ? agent.localPort() : agent.localPort(virtualServers.size() - 1)));

            ByteBuffer[] packets = buildPackets(2 * PACKETS, devices);
            ByteBuffer response = ByteBuffer.allocateDirect(4096);
            FakeCluster cluster = new FakeCluster(fromCluster);

            run(agent, client, packets, 0, PACKETS, toCluster, cluster, response, clock); // warm-up
            long before = THREADS.getCurrentThreadAllocatedBytes();
            run(agent, client, packets, PACKETS, PACKETS, toCluster, cluster, response, clock);
            long allocated = THREADS.getCurrentThreadAllocatedBytes() - before;

            assertThat(stats.get(ServerStats.Counter.RESPONSES_SENT)).isEqualTo(2L * PACKETS);
            assertThat(allocated)
                    .as("bytes allocated for %d packets (%.3f per packet)", PACKETS, (double) allocated / PACKETS)
                    .isLessThan(64 * 1024);
            return counters;
        } finally {
            agent.onClose();
        }
    }

    private static void run(
            UdpAgent agent,
            DatagramChannel client,
            ByteBuffer[] packets,
            int from,
            int count,
            OneToOneRingBuffer toCluster,
            FakeCluster cluster,
            ByteBuffer response,
            long[] clock)
            throws Exception {
        for (int i = from; i < from + count; i++) {
            packets[i].clear();
            client.write(packets[i]);
            clock[0] += 1_000_000; // 1 ms per packet: cache entries expire, so its size stays steady
            int responses = 0;
            for (int spin = 0; responses == 0 && spin < 1_000_000; spin++) {
                agent.doWork();
                toCluster.read(cluster);
                agent.doWork();
                response.clear();
                responses = client.read(response);
            }
            if (responses <= 0) {
                throw new AssertionError("no response for packet " + i);
            }
        }
    }

    /** Answers every command with AccountingCommitted, like the cluster leader. */
    static final class FakeCluster implements MessageHandler {
        private final OneToOneRingBuffer fromCluster;
        private final MessageHeaderDecoder header = new MessageHeaderDecoder();
        private final AccountingCommandDecoder command = new AccountingCommandDecoder();
        private final AccountingCommittedEncoder committed = new AccountingCommittedEncoder();
        private final MessageHeaderEncoder headerEncoder = new MessageHeaderEncoder();
        private final UnsafeBuffer out = new UnsafeBuffer(new byte[64]);

        FakeCluster(OneToOneRingBuffer fromCluster) {
            this.fromCluster = fromCluster;
        }

        @Override
        public void onMessage(int msgTypeId, org.agrona.MutableDirectBuffer buffer, int index, int length) {
            command.wrapAndApplyHeader(buffer, index, header.wrap(buffer, index));
            committed
                    .wrapAndApplyHeader(out, 0, headerEncoder)
                    .correlationId(command.correlationId())
                    .outcome(Outcome.APPLIED)
                    .eventId(index);
            fromCluster.write(
                    UdpAgent.COMMITTED_MSG, out, 0, MessageHeaderEncoder.ENCODED_LENGTH + committed.encodedLength());
        }
    }

    /** Distinct signed interim updates (different session time → different event, different authenticator). */
    private static ByteBuffer[] buildPackets(int n, boolean devices) {
        ByteBuffer[] packets = new ByteBuffer[n];
        UnsafeBuffer buffer = new UnsafeBuffer(new byte[512]);
        RadiusPacketEncoder encoder = new RadiusPacketEncoder();
        RadiusAuthenticator authenticator = new RadiusAuthenticator();
        for (int i = 0; i < n; i++) {
            int length = encoder.wrap(buffer, 0)
                    .header(RadiusCode.ACCOUNTING_REQUEST, i & 0xFF)
                    .uint32(40, 3)
                    .attribute(44, "session-" + (i % 1000))
                    .attribute(1, "user@isp.example")
                    // no NAS-Identifier: the second identity, the MAC in Called-Station-Id, is normalised
                    .attribute(devices ? 30 : 31, String.format("AA-BB-CC-DD-EE-%02X:Guest", i % 50))
                    .ipv4(4, 0x7F000001L)
                    .uint32(46, i)
                    .uint32(42, i * 10L)
                    .uint32(43, i * 20L)
                    .uint32(55, 1_780_000_000L + i)
                    .vendorAttribute(9, 1, "connect-progress=LAN Ses Up")
                    .finish();
            authenticator.signAccountingRequest(buffer, 0, length, -1, UdpAgentTest.SECRET);
            ByteBuffer packet = ByteBuffer.allocateDirect(length);
            buffer.getBytes(0, packet, length);
            packets[i] = packet;
        }
        return packets;
    }

    /** Access-Requests (Phase 5.2): receive, slot, worker decision, signed reply, send — no allocation per request. */
    @Test
    void accessRequestPathDoesNotAllocate() throws Exception {
        accessPath("arctangent", 0, AuthStats.Counter.ACCEPTED);
    }

    /** Access-Rejects held back by the agent (ADR 0057): the delay queue allocates nothing either. */
    @Test
    void delayedRejectsDoNotAllocate() throws Exception {
        accessPath("wrong-pass", 1_000_000, AuthStats.Counter.REJECTED);
    }

    /** Access-Requests from devices behind an entry that lists them by MAC (ADR 0077), accepted and counted. */
    @Test
    void accessRequestsFromListedDevicesDoNotAllocate() throws Exception {
        accessPath("arctangent", 0, AuthStats.Counter.ACCEPTED, true);
    }

    private void accessPath(String passwordText, long rejectDelayNanos, AuthStats.Counter expected) throws Exception {
        accessPath(passwordText, rejectDelayNanos, expected, false);
    }

    private void accessPath(String passwordText, long rejectDelayNanos, AuthStats.Counter expected, boolean devices)
            throws Exception {
        long[] clock = {1_000_000_000L};
        AuthStats stats = new AuthStats();
        AccessSlots slots = new AccessSlots(64);
        UnsafeBuffer password = new UnsafeBuffer(new byte[128]);
        AccessHandler handler = context -> {
            int n = context.credentials()
                    .decryptUserPassword(context.request(), context.nas().secret(), password, 0);
            context.reply().uint32(27, 3600);
            return n == 10 && password.getByte(0) == 'a' ? AccessHandler.ACCEPT : AccessHandler.REJECT;
        };
        AuthAgent agent = new AuthAgent(
                UdpAgentTest.config(Duration.ZERO, 1024),
                new AuthConfig(true, 0, 1, 64, 4096, Duration.ofMillis(1)),
                devices
                        ? NasRegistry.of(java.util.List.of(NasClient.builder("local", 1001)
                                .network(0x7F000001, 32)
                                .secret(AuthAgentTest.SECRET)
                                .accessMessageAuthenticator(NasClient.MessageAuthenticatorPolicy.REQUIRED)
                                .identity(NasClient.Identity.CALLED_STATION_ID)
                                .build()))
                        : AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.REQUIRED),
                slots,
                stats,
                () -> clock[0]);
        AccessWorker worker = new AccessWorker(0, slots, handler, stats);
        VirtualServerStats counters = new VirtualServerStats(1); // per NAS entry too (ADR 0075): measured with them
        agent.virtualServers(
                VirtualServers.from(io.radiusward.common.config.Config.of(java.util.Map.of()), "127.0.0.1", 0, 0),
                counters);
        worker.virtualServerStats(counters);
        agent.rejectDelay(Duration.ofNanos(rejectDelayNanos));
        agent.onStart();
        try (DatagramChannel client = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0))) {
            client.configureBlocking(false);
            client.connect(new InetSocketAddress("127.0.0.1", agent.localPort()));
            ByteBuffer[] requests = new ByteBuffer[2 * PACKETS];
            for (int i = 0; i < requests.length; i++) {
                byte[] r = devices
                        ? io.radiusward.client.PacketBuilder.accessRequest(i & 0xFF)
                                .attribute(1, "nemo")
                                .password(passwordText)
                                .attribute(30, String.format("AA-BB-CC-DD-EE-%02X:Guest", i % 50))
                                .messageAuthenticator()
                                .secret(AuthAgentTest.SECRET)
                                .build()
                        : AuthAgentTest.accessRequest(i & 0xFF, passwordText, true, false);
                requests[i] = ByteBuffer.allocateDirect(r.length).put(r).flip();
            }
            ByteBuffer response = ByteBuffer.allocateDirect(4096);
            runAccess(agent, worker, client, requests, 0, PACKETS, response, clock); // warm-up
            long before = THREADS.getCurrentThreadAllocatedBytes();
            runAccess(agent, worker, client, requests, PACKETS, PACKETS, response, clock);
            long allocated = THREADS.getCurrentThreadAllocatedBytes() - before;
            assertThat(stats.get(expected)).isEqualTo(2L * PACKETS);
            NasActivity.Snapshot counted = counters.nas().of("local");
            assertThat(counted.access()).as("counted per NAS entry").isEqualTo(2L * PACKETS);
            assertThat(expected == AuthStats.Counter.ACCEPTED ? counted.accepted() : counted.rejected())
                    .isEqualTo(2L * PACKETS);
            if (rejectDelayNanos > 0) {
                assertThat(stats.get(AuthStats.Counter.REJECTS_DELAYED)).isEqualTo(2L * PACKETS);
            }
            if (devices) {
                assertThat(counters.nas().devices().rows(1))
                        .as("each device's requests and acceptances")
                        .hasSize(50)
                        .allSatisfy(r -> assertThat(r.accepted()).isEqualTo(2L * PACKETS / 50));
            }
            assertThat(allocated)
                    .as(
                            "bytes allocated for %d Access-Requests (%.3f per request)",
                            PACKETS, (double) allocated / PACKETS)
                    .isLessThan(64 * 1024);
        } finally {
            agent.onClose();
        }
    }

    private static void runAccess(
            AuthAgent agent,
            AccessWorker worker,
            DatagramChannel client,
            ByteBuffer[] requests,
            int from,
            int count,
            ByteBuffer response,
            long[] clock)
            throws Exception {
        for (int i = from; i < from + count; i++) {
            requests[i].clear();
            client.write(requests[i]);
            clock[0] += 2_000_000; // 2 ms per request: cached replies expire, the cache stays small
            int responses = 0;
            for (int spin = 0; responses == 0 && spin < 1_000_000; spin++) {
                agent.doWork();
                worker.doWork();
                agent.doWork();
                clock[0] += 100_000; // 0.1 ms per round: delayed rejects come due
                response.clear();
                responses = client.read(response);
            }
            if (responses <= 0) {
                throw new AssertionError("no reply for request " + i);
            }
        }
    }

    /**
     * TACACS+ (ADR 0070) over plain TCP on one single-connection-mode connection: each authorization request read,
     * revealed with the device's key, checked, answered and the reply obfuscated, all without allocating.
     */
    @Test
    void tacacsPathDoesNotAllocate() throws Exception {
        long[] clock = {1_000_000_000L};
        byte[] key = "tac_plus_key".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        TacacsAgent agent = tacacsAgent(clock, key, null);
        agent.onStart();
        try (SocketChannel device = SocketChannel.open(new InetSocketAddress("127.0.0.1", agent.localPort(false)))) {
            device.configureBlocking(false);
            ByteBuffer request = tacacsRequest(key);
            ByteBuffer reply = ByteBuffer.allocateDirect(4096);
            tacacsRounds(agent, device, request, reply, PACKETS); // warm-up
            long before = THREADS.getCurrentThreadAllocatedBytes();
            tacacsRounds(agent, device, request, reply, PACKETS);
            long allocated = THREADS.getCurrentThreadAllocatedBytes() - before;

            assertThat(agent.get(false, TacacsAgent.Counter.REPLIES)).isEqualTo(2L * PACKETS);
            assertThat(allocated)
                    .as("bytes allocated for %d requests (%.3f per request)", PACKETS, (double) allocated / PACKETS)
                    .isLessThan(64 * 1024);
        } finally {
            agent.onClose();
        }
    }

    /** A plain TACACS+ agent for the device {@code local} at 127.0.0.1 with {@code key}. */
    private static TacacsAgent tacacsAgent(long[] clock, byte[] key, TacacsLink link) {
        return tacacsAgent(clock, key, link, null);
    }

    private static TacacsAgent tacacsAgent(
            long[] clock, byte[] key, TacacsLink link, TacacsAuthorizations authorizations) {
        return tacacsAgent(clock, key, link, authorizations, null);
    }

    private static TacacsAgent tacacsAgent(
            long[] clock, byte[] key, TacacsLink link, TacacsAuthorizations authorizations, TacacsClusterLink cluster) {
        return new TacacsAgent(
                new TacacsConfig(
                        true,
                        "127.0.0.1",
                        -1,
                        0,
                        null,
                        4,
                        4,
                        64 << 10,
                        true,
                        Duration.ofSeconds(10),
                        1,
                        Duration.ZERO,
                        8,
                        Duration.ofMinutes(2),
                        Duration.ofSeconds(10),
                        TacacsConfig.Authorization.NONE,
                        16,
                        java.util.Map.of("local", new TacacsConfig.Device(false, null, key))),
                UdpAgentTest.registry(NasClient.MessageAuthenticatorPolicy.OPTIONAL),
                () -> clock[0],
                link,
                authorizations,
                cluster,
                1);
    }

    /**
     * TACACS+ accounting (ADR 0070, T6), the agent's part: the record revealed and checked, its key hashed, the
     * {@code TacacsAccounting} command written for the cluster, the commit taken back and answered with SUCCESS; the
     * test thread answers for the cluster. Nothing allocated per record.
     */
    @Test
    void tacacsAccountingDoesNotAllocate() throws Exception {
        long[] clock = {1_000_000_000L};
        byte[] key = "tac_plus_key".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        TacacsClusterLink cluster = new TacacsClusterLink();
        TacacsAgent agent = tacacsAgent(clock, key, null, null, cluster);
        UnsafeBuffer b = new UnsafeBuffer(new byte[512]);
        byte[][] args = {
            "task_id=4321".getBytes(java.nio.charset.StandardCharsets.US_ASCII),
            "service=shell".getBytes(java.nio.charset.StandardCharsets.US_ASCII),
            "cmd=show running-config <cr>".getBytes(java.nio.charset.StandardCharsets.US_ASCII)
        };
        int length = new io.radiusward.tacacs.codec.TacacsEncoder()
                .header(0, 1, io.radiusward.tacacs.codec.Tacacs.FLAG_SINGLE_CONNECT, 0x0ACC)
                .acctRequest(
                        b,
                        0,
                        io.radiusward.tacacs.codec.Tacacs.ACCT_FLAG_STOP,
                        6,
                        15,
                        1,
                        1,
                        "alice".getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                        null,
                        null,
                        args,
                        3);
        new io.radiusward.tacacs.codec.Obfuscation().apply(b, 12, length - 12, 0x0ACC, 0xC0, 1, key);
        ByteBuffer request = ByteBuffer.allocateDirect(length);
        b.getBytes(0, request, length);
        ByteBuffer reply = ByteBuffer.allocateDirect(4096);
        FakeTacacsCluster leader = new FakeTacacsCluster(cluster);
        agent.onStart();
        try (SocketChannel device = SocketChannel.open(new InetSocketAddress("127.0.0.1", agent.localPort(false)))) {
            device.configureBlocking(false);
            accountingRounds(agent, cluster, leader, device, request, reply); // warm-up
            long before = THREADS.getCurrentThreadAllocatedBytes();
            accountingRounds(agent, cluster, leader, device, request, reply);
            long allocated = THREADS.getCurrentThreadAllocatedBytes() - before;

            assertThat(agent.get(false, TacacsAgent.Counter.ACCOUNTED)).isEqualTo(2L * PACKETS);
            assertThat(allocated)
                    .as("bytes allocated for %d records (%.3f per record)", PACKETS, (double) allocated / PACKETS)
                    .isLessThan(64 * 1024);
        } finally {
            agent.onClose();
        }
    }

    /** Answers every {@code TacacsAccounting} command with APPLIED, like the cluster leader. */
    static final class FakeTacacsCluster implements MessageHandler {
        private final TacacsClusterLink link;
        private final io.radiusward.protocol.MessageHeaderDecoder header =
                new io.radiusward.protocol.MessageHeaderDecoder();
        private final io.radiusward.protocol.TacacsAccountingDecoder command =
                new io.radiusward.protocol.TacacsAccountingDecoder();
        private final io.radiusward.protocol.TacacsAccountingResultEncoder result =
                new io.radiusward.protocol.TacacsAccountingResultEncoder();
        private final MessageHeaderEncoder headerEncoder = new MessageHeaderEncoder();
        private final UnsafeBuffer out = new UnsafeBuffer(new byte[64]);

        FakeTacacsCluster(TacacsClusterLink link) {
            this.link = link;
        }

        @Override
        public void onMessage(int msgTypeId, org.agrona.MutableDirectBuffer buffer, int index, int length) {
            command.wrapAndApplyHeader(buffer, index, header);
            result.wrapAndApplyHeader(out, 0, headerEncoder)
                    .correlationId(command.correlationId())
                    .outcome(io.radiusward.protocol.TacacsAccountingOutcome.APPLIED)
                    .eventId(1);
            link.fromCluster.write(
                    TacacsClusterLink.RESULT_MSG, out, 0, MessageHeaderEncoder.ENCODED_LENGTH + result.encodedLength());
        }
    }

    private static void accountingRounds(
            TacacsAgent agent,
            TacacsClusterLink cluster,
            FakeTacacsCluster leader,
            SocketChannel device,
            ByteBuffer request,
            ByteBuffer reply)
            throws Exception {
        for (int i = 0; i < PACKETS; i++) {
            request.clear();
            while (request.hasRemaining()) {
                device.write(request);
            }
            int read = 0;
            for (int spin = 0; read == 0 && spin < 1_000_000; spin++) {
                agent.doWork();
                cluster.toCluster.read(leader);
                agent.doWork();
                reply.clear();
                read = device.read(reply);
            }
            if (read <= 0) {
                throw new AssertionError("no reply for record " + i);
            }
        }
    }

    /**
     * TACACS+ command authorization (ADR 0070, T5), the agent's part: the request revealed and checked, copied into a
     * slot for the workers, their PASS_ADD taken back, obfuscated and sent; the test thread answers for the workers
     * (which decide on threads of their own and may allocate, as the RADIUS rules do). Nothing allocated per request.
     */
    @Test
    void tacacsAuthorizationDoesNotAllocate() throws Exception {
        long[] clock = {1_000_000_000L};
        byte[] key = "tac_plus_key".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        TacacsAuthorizations slots = new TacacsAuthorizations(4, 64 << 10);
        TacacsAgent agent = tacacsAgent(clock, key, null, slots);
        UnsafeBuffer canned = new UnsafeBuffer(new byte[256]);
        int cannedLength = new io.radiusward.tacacs.codec.TacacsEncoder()
                .header(0, 2, io.radiusward.tacacs.codec.Tacacs.FLAG_SINGLE_CONNECT, 0x5EED)
                .authorResponse(
                        canned,
                        0,
                        io.radiusward.tacacs.codec.Tacacs.AUTHOR_STATUS_PASS_ADD,
                        new byte[][] {"priv-lvl=15".getBytes(java.nio.charset.StandardCharsets.US_ASCII)},
                        1,
                        null,
                        null);
        agent.onStart();
        try (SocketChannel device = SocketChannel.open(new InetSocketAddress("127.0.0.1", agent.localPort(false)))) {
            device.configureBlocking(false);
            ByteBuffer request = tacacsRequest(key);
            ByteBuffer reply = ByteBuffer.allocateDirect(4096);
            authorizationRounds(agent, slots, canned, cannedLength, device, request, reply); // warm-up
            long before = THREADS.getCurrentThreadAllocatedBytes();
            authorizationRounds(agent, slots, canned, cannedLength, device, request, reply);
            long allocated = THREADS.getCurrentThreadAllocatedBytes() - before;

            assertThat(agent.get(false, TacacsAgent.Counter.AUTHORIZED)).isEqualTo(2L * PACKETS);
            assertThat(allocated)
                    .as("bytes allocated for %d requests (%.3f per request)", PACKETS, (double) allocated / PACKETS)
                    .isLessThan(64 * 1024);
        } finally {
            agent.onClose();
        }
    }

    private static void authorizationRounds(
            TacacsAgent agent,
            TacacsAuthorizations slots,
            UnsafeBuffer canned,
            int cannedLength,
            SocketChannel device,
            ByteBuffer request,
            ByteBuffer reply)
            throws Exception {
        for (int i = 0; i < PACKETS; i++) {
            request.clear();
            while (request.hasRemaining()) {
                device.write(request);
            }
            int read = 0;
            for (int spin = 0; read == 0 && spin < 1_000_000; spin++) {
                agent.doWork();
                Integer id = slots.work.poll(); // the worker: its decision, already written
                if (id != null) {
                    slots.replyViews[id].putBytes(0, canned, 0, cannedLength);
                    slots.replyLength[id] = cannedLength;
                    slots.done.offer(id);
                }
                agent.doWork();
                reply.clear();
                read = device.read(reply);
            }
            if (read <= 0) {
                throw new AssertionError("no reply for request " + i);
            }
        }
    }

    /**
     * A TACACS+ PAP login (ADR 0070, T4): the START revealed and checked, a session opened, the login written as a
     * signed Access-Request to the auth agent's ring, its Access-Accept taken back and answered with PASS, the session
     * ended; the test thread answers for the auth agent. Nothing allocated per login.
     */
    @Test
    void tacacsLoginDoesNotAllocate() throws Exception {
        long[] clock = {1_000_000_000L};
        byte[] key = "tac_plus_key".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        NasRegistry registry = UdpAgentTest.registry(NasClient.MessageAuthenticatorPolicy.OPTIONAL);
        TacacsLink link = new TacacsLink(registry.clients().toArray(NasClient[]::new));
        TacacsAgent agent = tacacsAgent(clock, key, link);
        UnsafeBuffer accept = new UnsafeBuffer(new byte[20]);
        accept.putByte(0, (byte) RadiusCode.ACCESS_ACCEPT);
        accept.putShort(2, (short) 20, java.nio.ByteOrder.BIG_ENDIAN);
        MessageHandler authAgent =
                (type, buffer, index, length) -> RadsecLink.reply(link.fromAuth, buffer.getLong(index), accept, 0, 20);
        agent.onStart();
        try (SocketChannel device = SocketChannel.open(new InetSocketAddress("127.0.0.1", agent.localPort(false)))) {
            device.configureBlocking(false);
            UnsafeBuffer b = new UnsafeBuffer(new byte[512]);
            int length = new io.radiusward.tacacs.codec.TacacsEncoder()
                    .header(1, 1, io.radiusward.tacacs.codec.Tacacs.FLAG_SINGLE_CONNECT, 0x10C1)
                    .authenStart(
                            b,
                            0,
                            io.radiusward.tacacs.codec.Tacacs.AUTHEN_LOGIN,
                            1,
                            io.radiusward.tacacs.codec.Tacacs.AUTHEN_TYPE_PAP,
                            io.radiusward.tacacs.codec.Tacacs.AUTHEN_SVC_LOGIN,
                            "alice".getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                            "tty0".getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                            "192.0.2.9".getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                            "arctangent".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            new io.radiusward.tacacs.codec.Obfuscation().apply(b, 12, length - 12, 0x10C1, 0xC1, 1, key);
            ByteBuffer request = ByteBuffer.allocateDirect(length);
            b.getBytes(0, request, length);
            ByteBuffer reply = ByteBuffer.allocateDirect(4096);
            loginRounds(agent, link, authAgent, device, request, reply); // warm-up
            long before = THREADS.getCurrentThreadAllocatedBytes();
            loginRounds(agent, link, authAgent, device, request, reply);
            long allocated = THREADS.getCurrentThreadAllocatedBytes() - before;

            assertThat(agent.get(false, TacacsAgent.Counter.PASSED)).isEqualTo(2L * PACKETS);
            assertThat(allocated)
                    .as("bytes allocated for %d logins (%.3f per login)", PACKETS, (double) allocated / PACKETS)
                    .isLessThan(64 * 1024);
        } finally {
            agent.onClose();
        }
    }

    private static void loginRounds(
            TacacsAgent agent,
            TacacsLink link,
            MessageHandler authAgent,
            SocketChannel device,
            ByteBuffer request,
            ByteBuffer reply)
            throws Exception {
        for (int i = 0; i < PACKETS; i++) {
            request.clear();
            while (request.hasRemaining()) {
                device.write(request);
            }
            int read = 0;
            for (int spin = 0; read == 0 && spin < 1_000_000; spin++) {
                agent.doWork();
                link.toAuth.read(authAgent);
                agent.doWork();
                reply.clear();
                read = device.read(reply);
            }
            if (read <= 0) {
                throw new AssertionError("no reply for login " + i);
            }
        }
    }

    /** A command authorization in single-connection mode, obfuscated with {@code key}, in a direct buffer. */
    private static ByteBuffer tacacsRequest(byte[] key) {
        UnsafeBuffer b = new UnsafeBuffer(new byte[512]);
        byte[][] args = {
            "service=shell".getBytes(java.nio.charset.StandardCharsets.US_ASCII),
            "cmd=show".getBytes(java.nio.charset.StandardCharsets.US_ASCII),
            "cmd-arg=running-config".getBytes(java.nio.charset.StandardCharsets.US_ASCII)
        };
        int length = new io.radiusward.tacacs.codec.TacacsEncoder()
                .header(0, 1, io.radiusward.tacacs.codec.Tacacs.FLAG_SINGLE_CONNECT, 0x5EED)
                .authorRequest(
                        b,
                        0,
                        6,
                        15,
                        1,
                        1,
                        "alice".getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                        null,
                        null,
                        args,
                        3);
        new io.radiusward.tacacs.codec.Obfuscation().apply(b, 12, length - 12, 0x5EED, 0xC0, 1, key);
        ByteBuffer request = ByteBuffer.allocateDirect(length);
        b.getBytes(0, request, length);
        return request;
    }

    private static void tacacsRounds(
            TacacsAgent agent, SocketChannel device, ByteBuffer request, ByteBuffer reply, int count) throws Exception {
        for (int i = 0; i < count; i++) {
            request.clear();
            while (request.hasRemaining()) {
                device.write(request);
            }
            int read = 0;
            for (int spin = 0; read == 0 && spin < 1_000_000; spin++) {
                agent.doWork();
                reply.clear();
                read = device.read(reply);
            }
            if (read <= 0) {
                throw new AssertionError("no reply for request " + i);
            }
        }
    }

    /**
     * Accounting over RADIUS over TCP (ADR 0045): the RadSec agent's selector loop reads each request and hands it to
     * the accounting agent, and writes the reply after the commit; TLS left out, whose engine allocates on its own.
     */
    @Test
    void radiusOverTcpDoesNotAllocate() throws Exception {
        long[] clock = {1_000_000_000L};
        NasRegistry registry = UdpAgentTest.registry(NasClient.MessageAuthenticatorPolicy.OPTIONAL);
        RadsecLink link = new RadsecLink(StreamClients.of( // local over plain TCP
                registry, java.util.Map.of(), java.util.Map.of(), java.util.Set.of("local"), StreamClients.NONE));
        OneToOneRingBuffer toCluster = UdpAgentTest.ring();
        OneToOneRingBuffer fromCluster = UdpAgentTest.ring();
        UdpAgent udp = new UdpAgent(
                UdpAgentTest.config(Duration.ZERO, 1024),
                registry,
                UdpAgentTest.FORMATS,
                toCluster,
                fromCluster,
                new ServerStats(),
                () -> clock[0],
                link);
        RadsecConfig config = new RadsecConfig(
                true,
                "127.0.0.1",
                0,
                null,
                java.util.List.of(),
                4,
                Duration.ofSeconds(10),
                1,
                Duration.ZERO,
                java.util.Map.of(),
                false,
                RadsecConfig.Dtls.DISABLED,
                new RadsecConfig.Plain(true, 0, 0, java.util.Set.of("local")));
        RadsecAgent radsec = new RadsecAgent(config, registry, link, false, () -> clock[0]);
        udp.onStart();
        radsec.onStart();
        try (SocketChannel nas = SocketChannel.open(new InetSocketAddress("127.0.0.1", radsec.localTcpPort(false)))) {
            nas.configureBlocking(false);
            ByteBuffer[] packets = buildPackets(2 * PACKETS, false);
            ByteBuffer response = ByteBuffer.allocateDirect(4096);
            FakeCluster cluster = new FakeCluster(fromCluster);
            tcpRounds(radsec, udp, nas, packets, 0, toCluster, cluster, response, clock); // warm-up
            long before = THREADS.getCurrentThreadAllocatedBytes();
            tcpRounds(radsec, udp, nas, packets, PACKETS, toCluster, cluster, response, clock);
            long allocated = THREADS.getCurrentThreadAllocatedBytes() - before;

            assertThat(radsec.getTcp(RadsecAgent.Counter.REPLIES)).isEqualTo(2L * PACKETS);
            assertThat(allocated)
                    .as("bytes allocated for %d packets (%.3f per packet)", PACKETS, (double) allocated / PACKETS)
                    .isLessThan(64 * 1024);
        } finally {
            radsec.onClose();
            udp.onClose();
        }
    }

    private static void tcpRounds(
            RadsecAgent radsec,
            UdpAgent udp,
            SocketChannel nas,
            ByteBuffer[] packets,
            int from,
            OneToOneRingBuffer toCluster,
            FakeCluster cluster,
            ByteBuffer response,
            long[] clock)
            throws Exception {
        for (int i = from; i < from + PACKETS; i++) {
            packets[i].clear();
            while (packets[i].hasRemaining()) {
                nas.write(packets[i]);
            }
            clock[0] += 1_000_000;
            int read = 0;
            for (int spin = 0; read == 0 && spin < 1_000_000; spin++) {
                radsec.doWork();
                udp.doWork();
                toCluster.read(cluster);
                udp.doWork();
                radsec.doWork();
                response.clear();
                read = nas.read(response);
            }
            if (read <= 0) {
                throw new AssertionError("no response for packet " + i);
            }
        }
    }
}

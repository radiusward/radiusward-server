/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.client.PacketBuilder;
import io.radiusward.common.Profile;
import io.radiusward.protocol.AccountingCommandDecoder;
import io.radiusward.protocol.AccountingCommittedEncoder;
import io.radiusward.protocol.AccountingRejectedEncoder;
import io.radiusward.protocol.MessageHeaderDecoder;
import io.radiusward.protocol.MessageHeaderEncoder;
import io.radiusward.protocol.Outcome;
import io.radiusward.protocol.RejectReason;
import io.radiusward.radius.codec.RadiusAuthenticator;
import io.radiusward.radius.codec.RadiusCode;
import io.radiusward.radius.codec.RadiusPacket;
import io.radiusward.radius.codec.VendorFormats;
import io.radiusward.radius.dictionary.DictionaryLoader;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.DatagramChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;
import org.agrona.BufferUtil;
import org.agrona.concurrent.UnsafeBuffer;
import org.agrona.concurrent.ringbuffer.OneToOneRingBuffer;
import org.agrona.concurrent.ringbuffer.RingBufferDescriptor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** The UDP agent over real loopback UDP, with the cluster played by the test through the ring buffers. */
class UdpAgentTest {

    static final byte[] SECRET = "testing123".getBytes(StandardCharsets.US_ASCII);
    static final VendorFormats FORMATS = VendorFormats.from(DictionaryLoader.loadBundled());

    record Command(
            long correlationId,
            int nasId,
            long status,
            long sessionHi,
            long sessionLo,
            long exactHi,
            long exactLo,
            String sessionId,
            long sessionTime,
            long inputOctets,
            int nasClientId,
            String nasDevice,
            boolean deviceUnknown,
            int idleTimeoutMinutes,
            long userKey,
            long deviceKey,
            String virtualServer) {}

    private final long[] clock = {1_000_000_000L};
    private final ServerStats stats = new ServerStats();
    private OneToOneRingBuffer toCluster;
    private OneToOneRingBuffer fromCluster;
    private UdpAgent agent;
    private DatagramChannel client;

    static ServerConfig config(Duration delay, int pendingCapacity) {
        return config(delay, pendingCapacity, "/tmp/unused");
    }

    /** With a media driver directory of the test's own, for a test that starts a whole RADIUS server. */
    static ServerConfig config(Duration delay, int pendingCapacity, String aeronDir) {
        return new ServerConfig(
                1,
                "127.0.0.1",
                0,
                1 << 20,
                List.of("localhost"),
                9000,
                "localhost",
                Profile.SMALL,
                pendingCapacity,
                Duration.ofSeconds(10),
                Duration.ofSeconds(1),
                Duration.ofSeconds(30),
                false,
                Profile.SMALL.idleStrategyName(),
                aeronDir,
                null,
                delay);
    }

    static NasRegistry registry(NasClient.MessageAuthenticatorPolicy policy) {
        return NasRegistry.of(List.of(NasClient.builder("local", 1001)
                .network(0x7F000001, 32)
                .secret(SECRET)
                .messageAuthenticator(policy)
                .build()));
    }

    void start(ServerConfig config, NasRegistry registry) throws IOException {
        toCluster = ring();
        fromCluster = ring();
        agent = new UdpAgent(config, registry, FORMATS, toCluster, fromCluster, stats, () -> clock[0]);
        agent.onStart();
        client = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0));
        client.configureBlocking(false);
        client.connect(new InetSocketAddress("127.0.0.1", agent.localPort()));
    }

    void start() throws IOException {
        start(config(Duration.ZERO, 1024), registry(NasClient.MessageAuthenticatorPolicy.OPTIONAL));
    }

    static OneToOneRingBuffer ring() {
        return new OneToOneRingBuffer(new UnsafeBuffer(
                BufferUtil.allocateDirectAligned((1 << 16) + RingBufferDescriptor.TRAILER_LENGTH, 64)));
    }

    @AfterEach
    void stop() throws IOException {
        if (agent != null) {
            agent.onClose();
        }
        if (client != null) {
            client.close();
        }
    }

    /**
     * ADR 0077, D2: accounting from a blocked device, or from one not registered where unknown devices are refused, is
     * answered nothing and never reaches the cluster; accounting without a MAC (an Interim leaving Called-Station-Id
     * out) goes on, its entry's secret having verified it.
     */
    @Test
    void accountingFromARefusedDeviceIsAnsweredNothingAndWithoutAMacItGoesOn() throws Exception {
        io.radiusward.common.config.Config settings = io.radiusward.common.config.Config.of(java.util.Map.of(
                "nas.hotel.address", "127.0.0.1",
                "nas.hotel.secret", new String(SECRET, StandardCharsets.US_ASCII),
                "nas.hotel.identity", "called-station-id",
                "nas.hotel.devices.unknown", "refuse"));
        VirtualServerStats counters = new VirtualServerStats(1);
        counters.nas()
                .devices()
                .registrations(List.of(
                        new NasDevices.Registration("hotel", "a483e7001122", "lobby", "registered", null, "t"),
                        new NasDevices.Registration("hotel", "f09fc2417a03", "cafe", "blocked", null, "t")));
        toCluster = ring();
        fromCluster = ring();
        agent = new UdpAgent(
                config(Duration.ZERO, 1024),
                NasRegistry.configured(settings),
                FORMATS,
                toCluster,
                fromCluster,
                stats,
                () -> clock[0]);
        VirtualServers servers = VirtualServers.from(settings, "127.0.0.1", 0, -1);
        agent.virtualServers(servers, counters, new VirtualServerDirectory(servers));
        agent.onStart();
        client = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0));
        client.configureBlocking(false);
        client.connect(new InetSocketAddress("127.0.0.1", agent.localPort(0)));

        send(deviceRequest(1, 1, "s-1", null, "F0-9F-C2-41-7A-03:Guest"));
        assertThat(commands()).as("blocked: not submitted").isEmpty();
        send(deviceRequest(2, 1, "s-2", null, "DC-A6-32-9E-11-FE:Guest"));
        assertThat(commands())
                .as("not registered, unknown ones refused: not submitted")
                .isEmpty();
        assertThat(stats.get(ServerStats.Counter.DEVICE_REFUSED)).isEqualTo(2);

        send(deviceRequest(3, 1, "s-3", null, "A4-83-E7-00-11-22:Guest"));
        List<Command> registered = commands();
        assertThat(registered).as("registered: submitted").hasSize(1);
        send(deviceRequest(4, 3, "s-3", null, null));
        assertThat(commands()).as("no MAC: the secret verified it, it goes on").hasSize(1);
        assertThat(stats.get(ServerStats.Counter.DEVICE_REFUSED)).isEqualTo(2);
        commit(registered.get(0).correlationId(), Outcome.APPLIED);
        assertThat(receive())
                .as("the registered device is answered after the commit")
                .isNotNull();

        assertThat(counters.nas().devices().rows(1))
                .filteredOn(r -> r.mac().equals("f09fc2417a03"))
                .singleElement()
                .satisfies(r -> {
                    assertThat(r.accounting()).isEqualTo(1);
                    assertThat(r.refused()).isEqualTo(1);
                });
    }

    // ---- helpers ---------------------------------------------------------------------------------

    void send(byte[] packet) throws Exception {
        client.write(ByteBuffer.wrap(packet));
        work();
    }

    void work() throws Exception {
        for (int i = 0; i < 20; i++) {
            agent.doWork();
            Thread.sleep(1);
        }
    }

    List<Command> commands() {
        List<Command> commands = new ArrayList<>();
        MessageHeaderDecoder header = new MessageHeaderDecoder();
        AccountingCommandDecoder d = new AccountingCommandDecoder();
        toCluster.read((type, buffer, index, length) -> {
            d.wrapAndApplyHeader(buffer, index, header.wrap(buffer, index));
            commands.add(new Command(
                    d.correlationId(),
                    d.nasId(),
                    d.statusType(),
                    d.sessionKeyHi(),
                    d.sessionKeyLo(),
                    d.exactKeyHi(),
                    d.exactKeyLo(),
                    d.sessionId(),
                    d.sessionTime(),
                    d.inputOctets(),
                    d.nasClientId(),
                    nasDevice(d),
                    d.flags().deviceUnknown(),
                    d.idleTimeoutMinutes(),
                    d.userKey(),
                    d.deviceKey(),
                    d.virtualServer())); // read after nasDevice, as the fields are written
        });
        return commands;
    }

    private static String nasDevice(AccountingCommandDecoder d) {
        d.skipRawAttributes();
        return d.nasDevice();
    }

    void commit(long correlationId, Outcome outcome) throws Exception {
        UnsafeBuffer b = new UnsafeBuffer(new byte[64]);
        AccountingCommittedEncoder e = new AccountingCommittedEncoder();
        e.wrapAndApplyHeader(b, 0, new MessageHeaderEncoder())
                .correlationId(correlationId)
                .outcome(outcome)
                .eventId(7);
        fromCluster.write(UdpAgent.COMMITTED_MSG, b, 0, MessageHeaderEncoder.ENCODED_LENGTH + e.encodedLength());
        work();
    }

    void reject(long correlationId) throws Exception {
        UnsafeBuffer b = new UnsafeBuffer(new byte[64]);
        AccountingRejectedEncoder e = new AccountingRejectedEncoder();
        e.wrapAndApplyHeader(b, 0, new MessageHeaderEncoder())
                .correlationId(correlationId)
                .reason(RejectReason.CAPACITY);
        fromCluster.write(UdpAgent.REJECTED_MSG, b, 0, MessageHeaderEncoder.ENCODED_LENGTH + e.encodedLength());
        work();
    }

    byte[] receive() throws IOException {
        ByteBuffer in = ByteBuffer.allocate(4096);
        int n = client.read(in);
        return n <= 0 ? null : Arrays.copyOf(in.array(), n);
    }

    static RadiusPacket wrap(byte[] bytes) {
        RadiusPacket p = new RadiusPacket();
        p.wrap(new UnsafeBuffer(bytes), 0, bytes.length);
        return p;
    }

    static boolean verifiesAgainst(byte[] response, byte[] request) {
        return new RadiusAuthenticator().verifyResponse(wrap(response), new UnsafeBuffer(request), 4, SECRET);
    }

    static byte[] fixture(String vendor, String event) throws IOException {
        return fixture(Path.of("../radius-codec/src/test/resources/fixtures", vendor, event + ".fixture"));
    }

    static byte[] fixture(Path file) throws IOException {
        for (String line : Files.readAllLines(file)) {
            if (line.startsWith("packet:")) {
                return HexFormat.of().parseHex(line.substring(7).trim());
            }
        }
        throw new IllegalStateException("no packet in " + file);
    }

    /** Same event retransmitted by a NAS: new Identifier, Acct-Delay-Time added, re-signed. */
    static byte[] retransmitted(byte[] original, int identifier, int delaySeconds) {
        UnsafeBuffer buffer = new UnsafeBuffer(new byte[RadiusPacket.MAX_LENGTH]);
        buffer.putBytes(0, original);
        buffer.putByte(1, (byte) identifier);
        int length = original.length;
        buffer.putByte(length, (byte) 41);
        buffer.putByte(length + 1, (byte) 6);
        buffer.putInt(length + 2, delaySeconds, java.nio.ByteOrder.BIG_ENDIAN);
        length += 6;
        buffer.putShort(2, (short) length, java.nio.ByteOrder.BIG_ENDIAN);
        new RadiusAuthenticator().signAccountingRequest(buffer, 0, length, -1, SECRET);
        return Arrays.copyOf(buffer.byteArray(), length);
    }

    static byte[] request(int identifier, boolean withMa, String sessionId, int status) {
        PacketBuilder request = PacketBuilder.accountingRequest(identifier)
                .uint32(40, status)
                .attribute(44, sessionId)
                .attribute(33, "proxy-a")
                .attribute(33, "proxy-b");
        if (withMa) {
            request.messageAuthenticator();
        }
        return request.secret(SECRET).build();
    }

    // ---- tests -----------------------------------------------------------------------------------

    @Test
    void submittedThenAnsweredOnlyAfterCommit() throws Exception {
        start();
        byte[] start = fixture("cisco", "start");
        send(start);
        List<Command> commands = commands();
        assertThat(commands).hasSize(1);
        Command c = commands.get(0);
        assertThat(c.nasId()).isEqualTo(1001);
        assertThat(c.status()).isEqualTo(1);
        assertThat(c.sessionId()).isEqualTo("00000A1B");
        assertThat(receive()).as("no ACK before commit").isNull();

        commit(c.correlationId(), Outcome.APPLIED);
        byte[] response = receive();
        assertThat(response).isNotNull();
        assertThat(wrap(response).code()).isEqualTo(RadiusCode.ACCOUNTING_RESPONSE);
        assertThat(wrap(response).identifier()).isEqualTo(wrap(start).identifier());
        assertThat(verifiesAgainst(response, start)).isTrue();
        assertThat(stats.get(ServerStats.Counter.COMMITTED)).isEqualTo(1);
        assertThat(stats.get(ServerStats.Counter.RESPONSES_SENT)).isEqualTo(1);
    }

    @Test
    void retransmitsWhilePendingAreDroppedAndAfterCommitAnsweredFromCache() throws Exception {
        start();
        byte[] packet = fixture("huawei", "interim");
        send(packet);
        send(packet);
        List<Command> commands = commands();
        assertThat(commands).as("one submission only").hasSize(1);
        assertThat(stats.get(ServerStats.Counter.RETRANSMIT_IN_FLIGHT)).isEqualTo(1);

        commit(commands.get(0).correlationId(), Outcome.APPLIED);
        assertThat(receive()).isNotNull();
        send(packet);
        byte[] cached = receive();
        assertThat(cached).as("answered from the cache").isNotNull();
        assertThat(verifiesAgainst(cached, packet)).isTrue();
        assertThat(commands()).as("no cluster round trip").isEmpty();
        assertThat(stats.get(ServerStats.Counter.CACHE_HITS)).isEqualTo(1);
    }

    @Test
    void eventKeysIgnoreIdentifierAndDelayForAllFixtures() throws Exception {
        start(config(Duration.ZERO, 4096), registry(NasClient.MessageAuthenticatorPolicy.OPTIONAL));
        List<Path> fixtures;
        try (Stream<Path> walk = Files.walk(Path.of("../radius-codec/src/test/resources/fixtures"))) {
            fixtures =
                    walk.filter(p -> p.toString().endsWith(".fixture")).sorted().toList();
        }
        assertThat(fixtures).hasSizeGreaterThanOrEqualTo(21);
        for (Path file : fixtures) {
            byte[] original = fixture(file);
            send(original);
            send(retransmitted(original, (original[1] + 1) & 0xFF, 5));
            List<Command> commands = commands();
            assertThat(commands).as(file.toString()).hasSize(2);
            Command a = commands.get(0);
            Command b = commands.get(1);
            assertThat(b.sessionHi()).as(file + " session key").isEqualTo(a.sessionHi());
            assertThat(b.sessionLo()).isEqualTo(a.sessionLo());
            assertThat(b.exactHi()).as(file + " exact key").isEqualTo(a.exactHi());
            assertThat(b.exactLo()).isEqualTo(a.exactLo());
            commit(a.correlationId(), Outcome.APPLIED);
            commit(b.correlationId(), Outcome.DUPLICATE);
            assertThat(receive()).isNotNull();
            assertThat(receive()).isNotNull();
        }
    }

    @Test
    void sixtyFourBitCountersAreCombined() throws Exception {
        start();
        send(fixture("cisco", "stop"));
        Command c = commands().get(0);
        assertThat(c.sessionTime()).isEqualTo(7260);
        assertThat(c.inputOctets()).isEqualTo(734_003_200L);
    }

    @Test
    void rejectedOrInvalidPacketsAreSilent() throws Exception {
        start(
                config(Duration.ZERO, 16),
                NasRegistry.of(List.of(NasClient.builder("other", 1)
                        .network(0x0A000001, 32)
                        .secret(SECRET)
                        .messageAuthenticator(NasClient.MessageAuthenticatorPolicy.OFF)
                        .build())));
        send(fixture("cisco", "start"));
        assertThat(stats.get(ServerStats.Counter.UNKNOWN_NAS)).isEqualTo(1);
        agent.onClose();
        client.close();

        start();
        byte[] tampered = fixture("cisco", "start");
        tampered[tampered.length - 1] ^= 1;
        send(tampered);
        assertThat(stats.get(ServerStats.Counter.AUTHENTICATOR_FAILED)).isEqualTo(1);
        send(new byte[] {4, 1, 0, 30});
        assertThat(stats.get(ServerStats.Counter.MALFORMED)).isEqualTo(1);
        byte[] accessRequest = fixture("cisco", "start");
        accessRequest[0] = RadiusCode.ACCESS_REQUEST;
        send(accessRequest);
        assertThat(stats.get(ServerStats.Counter.NOT_ACCOUNTING)).isEqualTo(1);
        assertThat(commands()).isEmpty();
        assertThat(receive()).isNull();

        byte[] packet = request(9, false, "s-rej", 1);
        send(packet);
        reject(commands().get(0).correlationId());
        assertThat(receive()).as("rejected: stay silent").isNull();
        send(packet);
        assertThat(commands()).as("cache cleared, retransmit resubmitted").hasSize(1);
    }

    @Test
    void messageAuthenticatorPolicyAndProxyState() throws Exception {
        start(config(Duration.ZERO, 16), registry(NasClient.MessageAuthenticatorPolicy.REQUIRED));
        send(request(1, false, "s1", 1));
        assertThat(stats.get(ServerStats.Counter.MESSAGE_AUTHENTICATOR_FAILED)).isEqualTo(1);
        assertThat(commands()).isEmpty();

        byte[] withMa = request(2, true, "s2", 1);
        send(withMa);
        Command c = commands().get(0);
        commit(c.correlationId(), Outcome.APPLIED);
        byte[] response = receive();
        RadiusPacket view = wrap(response);
        assertThat(view.hasMessageAuthenticator()).isTrue();
        assertThat(new RadiusAuthenticator()
                        .verifyResponseMessageAuthenticator(view, new UnsafeBuffer(withMa), 4, SECRET))
                .isTrue();
        assertThat(verifiesAgainst(response, withMa)).isTrue();
        String hex = HexFormat.of().formatHex(response);
        assertThat(hex)
                .contains(HexFormat.of().formatHex("proxy-a".getBytes()))
                .contains(HexFormat.of().formatHex("proxy-b".getBytes()));
    }

    /** A full response cache forgets its oldest answer: that retransmission goes to the cluster, which knows the event. */
    @Test
    void aRetransmissionOfAnAnswerForgottenByAFullCacheIsAnsweredByTheCluster() throws Exception {
        ServerConfig c = config(Duration.ZERO, 1024);
        start(
                new ServerConfig(
                        c.serverId(),
                        c.listenHost(),
                        c.listenPort(),
                        c.socketReceiveBuffer(),
                        c.clusterMembers(),
                        c.clusterBasePort(),
                        c.egressHost(),
                        c.profile(),
                        c.pendingCapacity(),
                        c.pendingTimeout(),
                        c.resubmitAfter(),
                        c.responseCacheTtl(),
                        2,
                        c.dedicatedThreads(),
                        c.idleStrategy(),
                        c.aeronDir(),
                        c.dictionaryDir(),
                        c.debugResponseDelay(),
                        c.answerTimeout()),
                registry(NasClient.MessageAuthenticatorPolicy.OPTIONAL));
        byte[][] packets = new byte[3][];
        long firstKey = 0;
        for (int i = 0; i < 3; i++) {
            packets[i] = request(i, false, "s-" + i, 3);
            send(packets[i]);
            Command command = commands().get(0);
            firstKey = i == 0 ? command.exactHi() : firstKey;
            commit(command.correlationId(), Outcome.APPLIED);
            assertThat(receive()).isNotNull();
        }
        send(packets[2]);
        assertThat(verifiesAgainst(receive(), packets[2])).as("still kept").isTrue();
        assertThat(commands()).isEmpty();

        send(packets[0]);
        assertThat(receive()).as("no answer without a commit").isNull();
        List<Command> again = commands();
        assertThat(again).hasSize(1);
        assertThat(again.get(0).exactHi()).as("the same event").isEqualTo(firstKey);
        commit(again.get(0).correlationId(), Outcome.DUPLICATE);
        assertThat(verifiesAgainst(receive(), packets[0])).isTrue();
        assertThat(stats.get(ServerStats.Counter.CACHE_HITS)).isEqualTo(1);
    }

    /** The resubmission itself finds the ring full: the request is forgotten, not remembered as pending for good. */
    @Test
    void aResubmissionThatFindsTheRingFullIsForgotten() throws Exception {
        start();
        byte[] packet = request(5, false, "s-lost", 3);
        send(packet);
        assertThat(commands()).hasSize(1);
        clock[0] += Duration.ofMillis(1500).toNanos();
        UnsafeBuffer filler = new UnsafeBuffer(new byte[4096]);
        while (toCluster.write(99, filler, 0, 4096) || toCluster.write(99, filler, 0, 8)) {
            // to the last bytes
        }
        send(packet);
        assertThat(stats.get(ServerStats.Counter.RING_FULL)).isEqualTo(1);
        clock[0] += Duration.ofSeconds(5).toNanos();
        agent.doWork();
        assertThat(stats.pending()).isZero();
        assertThat(stats.cacheSize()).isZero();
    }

    @Test
    void retransmitOfALongPendingRequestIsResubmitted() throws Exception {
        start();
        byte[] packet = request(5, false, "s-lost", 3);
        send(packet);
        Command lost = commands().get(0); // e.g. offered to a leader that died before committing
        clock[0] += Duration.ofMillis(500).toNanos();
        send(packet);
        assertThat(commands()).as("within 1 s: still in flight").isEmpty();
        clock[0] += Duration.ofSeconds(1).toNanos();
        send(packet);
        List<Command> again = commands();
        assertThat(again).as("resubmitted").hasSize(1);
        assertThat(again.get(0).exactHi()).isEqualTo(lost.exactHi());
        assertThat(stats.get(ServerStats.Counter.RESUBMITTED)).isEqualTo(1);

        commit(lost.correlationId(), Outcome.APPLIED);
        assertThat(stats.get(ServerStats.Counter.LATE_COMMITS)).isEqualTo(1);
        assertThat(receive()).isNull();
        commit(again.get(0).correlationId(), Outcome.DUPLICATE);
        assertThat(verifiesAgainst(receive(), packet)).isTrue();
    }

    @Test
    void newLeaderResubmitsEverythingPending() throws Exception {
        start();
        byte[] a = request(20, false, "nl-a", 1);
        byte[] b = request(21, false, "nl-b", 1);
        send(a);
        send(b);
        List<Command> first = commands();
        assertThat(first).hasSize(2);
        commit(first.get(0).correlationId(), Outcome.APPLIED); // a is done, b was lost with the old leader
        assertThat(receive()).isNotNull();

        fromCluster.write(UdpAgent.NEW_LEADER_MSG, new UnsafeBuffer(new byte[1]), 0, 1);
        work();
        List<Command> resubmitted = commands();
        assertThat(resubmitted).as("only the pending one").hasSize(1);
        assertThat(resubmitted.get(0).correlationId()).isEqualTo(first.get(1).correlationId());
        assertThat(resubmitted.get(0).exactHi()).isEqualTo(first.get(1).exactHi());
        assertThat(stats.get(ServerStats.Counter.RESUBMITTED_ON_NEW_LEADER)).isEqualTo(1);

        commit(resubmitted.get(0).correlationId(), Outcome.APPLIED);
        assertThat(verifiesAgainst(receive(), b)).isTrue();
    }

    /**
     * A request that arrives together with the word of a new leader (the cluster client's first connect, or a thread
     * that was not scheduled meanwhile) goes to the cluster once: the new leader is taken in before the request is
     * read, so it is not also resubmitted as a pending one.
     */
    @Test
    void aRequestArrivingWithANewLeaderIsSubmittedOnce() throws Exception {
        start();
        fromCluster.write(UdpAgent.NEW_LEADER_MSG, new UnsafeBuffer(new byte[1]), 0, 1);
        client.write(ByteBuffer.wrap(request(30, false, "nl-c", 1)));
        Thread.sleep(50); // both waiting when the agent next runs
        agent.doWork();
        assertThat(commands()).as("submitted, not resubmitted as well").hasSize(1);
        assertThat(stats.get(ServerStats.Counter.RESUBMITTED_ON_NEW_LEADER)).isZero();
    }

    @Test
    void pendingRequestsTimeOutAndLateCommitsAreIgnored() throws Exception {
        start();
        byte[] packet = request(3, false, "s-late", 1);
        send(packet);
        Command c = commands().get(0);
        clock[0] += Duration.ofSeconds(11).toNanos();
        work();
        assertThat(stats.get(ServerStats.Counter.TIMED_OUT)).isEqualTo(1);
        commit(c.correlationId(), Outcome.APPLIED);
        assertThat(stats.get(ServerStats.Counter.LATE_COMMITS)).isEqualTo(1);
        assertThat(receive()).isNull();
        send(packet);
        assertThat(commands()).as("NAS retransmit is submitted again").hasSize(1);
    }

    @Test
    void debugResponseDelay() throws Exception {
        start(config(Duration.ofSeconds(1), 16), registry(NasClient.MessageAuthenticatorPolicy.OFF));
        send(request(4, false, "s-delay", 1));
        commit(commands().get(0).correlationId(), Outcome.APPLIED);
        assertThat(receive()).as("held back").isNull();
        clock[0] += Duration.ofSeconds(2).toNanos();
        work();
        assertThat(receive()).isNotNull();
    }

    @Test
    void sessionEventsWithoutSessionIdAreDropped() throws Exception {
        start();
        send(PacketBuilder.accountingRequest(5).uint32(40, 3).secret(SECRET).build());
        assertThat(stats.get(ServerStats.Counter.MISSING_SESSION_ID)).isEqualTo(1);
    }

    /** RFC 2866 §5.1: without Acct-Status-Type there is nothing to account; dropped and counted, never answered. */
    @Test
    void aRequestWithoutAcctStatusTypeIsDropped() throws Exception {
        start(config(Duration.ZERO, 16), registry(NasClient.MessageAuthenticatorPolicy.OFF));
        send(PacketBuilder.accountingRequest(1)
                .attribute(44, "s-no-status")
                .secret(SECRET)
                .build());
        assertThat(stats.get(ServerStats.Counter.MALFORMED)).isEqualTo(1);
        assertThat(commands()).isEmpty();
        assertThat(receive()).isNull();
    }

    /**
     * Proxy-State must come back in the answer, so it is kept with the pending request. More than the table holds for
     * one request cannot be answered correctly: dropped, its slot free again for the next.
     */
    @Test
    void moreProxyStateThanARequestMayCarryIsDroppedAndItsSlotFreed() throws Exception {
        start(config(Duration.ZERO, 1), registry(NasClient.MessageAuthenticatorPolicy.OFF));
        PacketBuilder tooMany = PacketBuilder.accountingRequest(1).uint32(40, 1).attribute(44, "s-proxied");
        for (int used = 0; used <= PendingTable.PROXY_STATE_CAPACITY; used += 102) {
            tooMany.attribute(33, "p".repeat(100));
        }
        send(tooMany.secret(SECRET).build());
        assertThat(stats.get(ServerStats.Counter.TOO_MANY_PROXY_STATES)).isEqualTo(1);
        assertThat(commands()).isEmpty();
        assertThat(receive()).isNull();

        send(request(2, false, "s-next", 1)); // the table has one slot: it must be free again
        assertThat(stats.get(ServerStats.Counter.PENDING_FULL)).isZero();
        assertThat(commands()).hasSize(1);
    }

    /**
     * The ring to the cluster is full: the request is dropped and counted, nothing is remembered of it, so the NAS's
     * retransmission is submitted once there is room. Never answered without a commit.
     */
    @Test
    void aFullRingToTheClusterDropsTheRequestAndItsRetransmissionIsSubmitted() throws Exception {
        start(config(Duration.ZERO, 16), registry(NasClient.MessageAuthenticatorPolicy.OFF));
        UnsafeBuffer filler = new UnsafeBuffer(new byte[4096]);
        int filled = 0;
        while (toCluster.write(99, filler, 0, 4096)) {
            filled++;
        }
        while (toCluster.write(99, filler, 0, 8)) {
            filled++; // to the last bytes
        }
        byte[] packet = request(1, false, "s-full", 1);
        send(packet);
        assertThat(stats.get(ServerStats.Counter.RING_FULL)).isEqualTo(1);
        assertThat(receive()).isNull();

        assertThat(toCluster.read((type, buffer, index, length) -> {}, filled + 16))
                .isGreaterThan(0);
        while (toCluster.read((type, buffer, index, length) -> {}) > 0) {
            // emptied
        }
        send(packet);
        List<Command> submitted = new ArrayList<>(commands());
        submitted.addAll(commands()); // a read stops at the ring's end, where the command wrapped to its start
        assertThat(submitted).as("not remembered as pending: submitted now").hasSize(1);
        assertThat(stats.get(ServerStats.Counter.RING_FULL)).isEqualTo(1);
    }

    /**
     * A request waits in the ring from the RadSec agent while a reload removes its NAS entry (S4): there is no entry
     * to verify it against or answer for any more. It is dropped, and the next one of an entry that stays goes on.
     */
    @Test
    void aRadsecRequestWhoseEntryAReloadRemovedMeanwhileIsDropped() throws Exception {
        NasClient local = NasClient.builder("local", 1001)
                .network(0x7F000001, 32)
                .secret(SECRET)
                .messageAuthenticator(NasClient.MessageAuthenticatorPolicy.OFF)
                .build();
        RadsecLink link = new RadsecLink(new NasClient[] {local, null}); // index 1: removed by a reload
        toCluster = ring();
        fromCluster = ring();
        agent = new UdpAgent(
                config(Duration.ZERO, 16),
                NasRegistry.of(List.of(local)),
                FORMATS,
                toCluster,
                fromCluster,
                stats,
                () -> clock[0],
                link);
        agent.onStart();

        byte[] ofTheRemoved = request(1, false, "s-removed", 1);
        assertThat(RadsecLink.request(link.toAccounting, 7L, 1, new UnsafeBuffer(ofTheRemoved), 0, ofTheRemoved.length))
                .isTrue();
        work();
        assertThat(commands()).as("nothing to account it to").isEmpty();
        assertThat(link.fromAccounting.size()).as("and nothing to answer").isZero();

        byte[] ofTheOther = request(2, false, "s-stays", 1);
        assertThat(RadsecLink.request(link.toAccounting, 8L, 0, new UnsafeBuffer(ofTheOther), 0, ofTheOther.length))
                .isTrue();
        work();
        assertThat(commands()).hasSize(1);
    }

    @Test
    void fullPendingTableDrops() throws Exception {
        start(config(Duration.ZERO, 1), registry(NasClient.MessageAuthenticatorPolicy.OFF));
        send(request(1, false, "a", 1));
        send(request(2, false, "b", 1));
        assertThat(stats.get(ServerStats.Counter.PENDING_FULL)).isEqualTo(1);
        assertThat(commands()).hasSize(1);
    }

    // ---- devices behind one NAS entry (ADR 0019) ------------------------------------------------

    static NasRegistry natRegistry() {
        return NasRegistry.of(List.of(NasClient.builder("cloud", 1001)
                .network(0x7F000000, 8)
                .secret(SECRET)
                .messageAuthenticator(NasClient.MessageAuthenticatorPolicy.OPTIONAL)
                .identity(NasClient.Identity.NAS_IDENTIFIER, NasClient.Identity.CALLED_STATION_ID)
                .build()));
    }

    /** An Accounting-Request from a device: {@code null} leaves an attribute out. */
    static byte[] deviceRequest(int identifier, int status, String sessionId, String nasIdentifier, String called) {
        PacketBuilder request = PacketBuilder.accountingRequest(identifier).uint32(40, status);
        if (sessionId != null) {
            request.attribute(44, sessionId);
        }
        if (nasIdentifier != null) {
            request.attribute(32, nasIdentifier);
        }
        if (called != null) {
            request.attribute(30, called);
        }
        return request.secret(SECRET).build();
    }

    @Test
    void devicesBehindOneAddressWithTheSameSessionIdAreSeparateSessions() throws Exception {
        start(config(Duration.ZERO, 1024), natRegistry());
        send(deviceRequest(1, 1, "00000001", "ap-1", null));
        send(deviceRequest(2, 1, "00000001", "ap-2", null));
        send(deviceRequest(3, 3, "00000001", "ap-1", null));
        List<Command> c = commands();
        assertThat(c).hasSize(3);
        assertThat(c.get(0).sessionHi())
                .as("other device, same Acct-Session-Id")
                .isNotEqualTo(c.get(1).sessionHi());
        assertThat(c.get(2).sessionHi()).as("same device").isEqualTo(c.get(0).sessionHi());
        assertThat(c.get(2).sessionLo()).isEqualTo(c.get(0).sessionLo());
        assertThat(c.get(0).nasId())
                .as("device scope")
                .isNotEqualTo(c.get(1).nasId())
                .isNotEqualTo(1001);
        assertThat(c.get(2).nasId()).isEqualTo(c.get(0).nasId());
        assertThat(c).allSatisfy(x -> {
            assertThat(x.nasClientId()).isEqualTo(1001);
            assertThat(x.deviceUnknown()).isFalse();
        });
        assertThat(c).extracting(Command::nasDevice).containsExactly("ap-1", "ap-2", "ap-1");
        assertThat(stats.get(ServerStats.Counter.IDENTITY_MISSING)).isZero();
    }

    @Test
    void nextIdentityAttributeWhenTheFirstIsMissingOrEmpty() throws Exception {
        start(config(Duration.ZERO, 1024), natRegistry());
        // Open-Mesh sends an empty NAS-Identifier; the MAC in Called-Station-Id identifies the AP
        send(deviceRequest(1, 1, "s", "", "AA-BB-CC-DD-EE-FF:Guest"));
        send(deviceRequest(2, 3, "s", null, "aa:bb:cc:dd:ee:ff"));
        List<Command> c = commands();
        assertThat(c).extracting(Command::nasDevice).containsExactly("aabbccddeeff", "aabbccddeeff");
        assertThat(c.get(1).sessionHi())
                .as("one device, however the MAC is written")
                .isEqualTo(c.get(0).sessionHi());
        assertThat(c.get(1).nasId()).isEqualTo(c.get(0).nasId());
    }

    @Test
    void missingIdentityFallsBackToTheEntryAndIsFlagged() throws Exception {
        start(config(Duration.ZERO, 1024), natRegistry());
        send(deviceRequest(1, 3, "s", null, null));
        send(deviceRequest(2, 7, null, null, null)); // Accounting-On without identity
        List<Command> c = commands();
        assertThat(c).hasSize(2).allSatisfy(x -> {
            assertThat(x.nasId()).as("the entry's own scope").isEqualTo(1001);
            assertThat(x.deviceUnknown()).isTrue();
            assertThat(x.nasDevice()).isEmpty();
        });
        assertThat(stats.get(ServerStats.Counter.IDENTITY_MISSING)).isEqualTo(2);
    }

    @Test
    void theEntrysIdleTimeoutTravelsWithEveryCommand() throws Exception {
        start(
                config(Duration.ZERO, 1024),
                NasRegistry.of(List.of(NasClient.builder("wifi", 1001)
                        .network(0x7F000001, 32)
                        .secret(SECRET)
                        .messageAuthenticator(NasClient.MessageAuthenticatorPolicy.OPTIONAL)
                        .idleTimeoutMinutes(15)
                        .build())));
        send(deviceRequest(1, 1, "s", null, null));
        assertThat(commands())
                .singleElement()
                .extracting(Command::idleTimeoutMinutes)
                .isEqualTo(15);
    }

    @Test
    void statusServerIsAnsweredOnlyWhileConnectedToTheCluster() throws Exception {
        start();
        byte[] status = AuthAgentTest.statusServer(5, true, SECRET);
        stats.connected(false);
        send(status);
        assertThat(receive()).as("no cluster: the NAS should fail over").isNull();
        stats.connected(true);
        send(status);
        byte[] response = receive();
        assertThat(response).isNotNull();
        assertThat(wrap(response).code()).isEqualTo(RadiusCode.ACCOUNTING_RESPONSE);
        assertThat(verifiesAgainst(response, status)).isTrue();
        assertThat(new RadiusAuthenticator()
                        .verifyResponseMessageAuthenticator(wrap(response), new UnsafeBuffer(status), 4, SECRET))
                .isTrue();
        send(AuthAgentTest.statusServer(6, false, SECRET));
        assertThat(receive()).isNull();
        assertThat(stats.get(ServerStats.Counter.STATUS_SERVER)).isEqualTo(1);
        assertThat(stats.get(ServerStats.Counter.STATUS_SERVER_IGNORED)).isEqualTo(2);
        assertThat(commands()).as("nothing for the cluster").isEmpty();
    }

    @Test
    void commandsCarryTheUserAndDeviceForSimultaneousUse() throws Exception {
        start();
        send(PacketBuilder.accountingRequest(1)
                .uint32(40, 1)
                .attribute(44, "s-1")
                .attribute(1, "Alice")
                .attribute(31, "aa-bb-cc-dd-ee-ff")
                .secret(SECRET)
                .build());
        send(deviceRequest(2, 1, "s-2", null, null));
        List<Command> commands = commands();
        assertThat(commands.get(0).userKey()).isEqualTo(UserKeysTest.user("alice"));
        assertThat(commands.get(0).deviceKey()).isEqualTo(UserKeysTest.device("AA:BB:CC:DD:EE:FF"));
        assertThat(commands.get(1).userKey()).as("no User-Name").isZero();
        assertThat(commands.get(1).deviceKey()).isZero();
    }

    @Test
    void sourceIpEntriesCarryNoDevice() throws Exception {
        start();
        send(deviceRequest(1, 1, "s", "ap-1", "aa-bb-cc-dd-ee-ff"));
        Command c = commands().get(0);
        assertThat(c.nasId()).isEqualTo(1001);
        assertThat(c.nasClientId()).isEqualTo(1001);
        assertThat(c.nasDevice()).isEmpty();
        assertThat(c.deviceUnknown()).isFalse();
        assertThat(c.idleTimeoutMinutes()).as("the cluster default").isZero();
    }

    static NasRegistry natRegistry(NasClient.Identity... identity) {
        return NasRegistry.of(List.of(NasClient.builder("cloud", 1001)
                .network(0x7F000000, 8)
                .secret(SECRET)
                .messageAuthenticator(NasClient.MessageAuthenticatorPolicy.OPTIONAL)
                .identity(identity)
                .build()));
    }

    /**
     * The attribute each vendor fixture sends in every accounting packet (Start, Interim, Stop); RFC 2866 only
     * requires NAS-IP-Address <em>or</em> NAS-Identifier, and the fixtures differ in which.
     */
    static final java.util.Map<String, NasClient.Identity> EVERY_PACKET = java.util.Map.ofEntries(
            java.util.Map.entry("aruba", NasClient.Identity.CALLED_STATION_ID), // AP MAC without separators
            java.util.Map.entry("cisco", NasClient.Identity.NAS_IP_ADDRESS),
            java.util.Map.entry("huawei", NasClient.Identity.NAS_IP_ADDRESS),
            java.util.Map.entry("juniper", NasClient.Identity.NAS_IDENTIFIER),
            java.util.Map.entry("juniper-erx", NasClient.Identity.NAS_IP_ADDRESS),
            java.util.Map.entry("meraki", NasClient.Identity.NAS_IP_ADDRESS),
            java.util.Map.entry("mikrotik", NasClient.Identity.NAS_IDENTIFIER),
            java.util.Map.entry("mikrotik-hotspot", NasClient.Identity.NAS_IDENTIFIER), // Called-Station-Id: a name
            java.util.Map.entry("open-mesh", NasClient.Identity.CALLED_STATION_ID), // NAS-Identifier is empty
            java.util.Map.entry("ruckus", NasClient.Identity.NAS_IP_ADDRESS),
            java.util.Map.entry("ubiquiti", NasClient.Identity.NAS_IDENTIFIER)); // the AP MAC

    @Test
    void everyVendorFixtureHasItsIdentityAttribute() throws IOException {
        try (Stream<Path> dirs = Files.list(Path.of("../radius-codec/src/test/resources/fixtures"))) {
            assertThat(EVERY_PACKET.keySet())
                    .as("add new fixture vendors to EVERY_PACKET")
                    .containsExactlyInAnyOrderElementsOf(
                            dirs.map(d -> d.getFileName().toString()).toList());
        }
    }

    @Test
    void openMeshEmptyNasIdentifierFallsBackToTheApMacInEveryPacket() throws Exception {
        start(
                config(Duration.ZERO, 1024),
                natRegistry(NasClient.Identity.NAS_IDENTIFIER, NasClient.Identity.CALLED_STATION_ID));
        for (String event : List.of("start", "interim", "stop")) {
            send(fixture("open-mesh", event));
        }
        List<Command> c = commands();
        assertThat(c).extracting(Command::nasDevice).containsOnly("ac8674123456");
        assertThat(c).extracting(Command::sessionHi).containsOnly(c.get(0).sessionHi());
        assertThat(stats.get(ServerStats.Counter.IDENTITY_FALLBACK))
                .as("consistent in every packet, so the session holds; the counter still shows the fallback")
                .isEqualTo(3);
        assertThat(stats.get(ServerStats.Counter.MALFORMED))
                .as("an empty attribute is not malformed")
                .isZero();
    }

    @Test
    void eachVendorKeepsItsSessionWithTheAttributeItSendsInEveryPacket() throws Exception {
        for (var vendor : new java.util.TreeMap<>(EVERY_PACKET).entrySet()) {
            stop();
            start(config(Duration.ZERO, 4096), natRegistry(vendor.getValue()));
            for (String event : List.of("start", "interim", "stop")) {
                send(fixture(vendor.getKey(), event));
            }
            List<Command> c = commands();
            assertThat(c)
                    .as(vendor.getKey())
                    .hasSize(3)
                    .allSatisfy(x -> assertThat(x.deviceUnknown()).isFalse());
            assertThat(c)
                    .as("%s: one device, one session", vendor.getKey())
                    .extracting(Command::sessionHi)
                    .containsOnly(c.get(0).sessionHi());
            assertThat(c).extracting(Command::nasDevice).containsOnly(c.get(0).nasDevice());
        }
        assertThat(stats.get(ServerStats.Counter.IDENTITY_MISSING)).isZero();
        assertThat(stats.get(ServerStats.Counter.IDENTITY_FALLBACK)).isZero();
    }

    @Test
    void anAttributeMissingFromSomePacketsSplitsTheSessionAndIsCounted() throws Exception {
        // Meraki's BSSID is in the Start's Called-Station-Id only: Interim and Stop fall back to NAS-IP-Address
        start(
                config(Duration.ZERO, 4096),
                natRegistry(NasClient.Identity.CALLED_STATION_ID, NasClient.Identity.NAS_IP_ADDRESS));
        for (String event : List.of("start", "interim", "stop")) {
            send(fixture("meraki", event));
        }
        List<Command> c = commands();
        assertThat(c).extracting(Command::nasDevice).containsExactly("e0553d000001", "10.10.0.5", "10.10.0.5");
        assertThat(c.get(1).sessionHi())
                .as("split: choose attributes sent in every packet")
                .isNotEqualTo(c.get(0).sessionHi());
        assertThat(stats.get(ServerStats.Counter.IDENTITY_FALLBACK)).isEqualTo(2);
    }

    @Test
    void aVirtualServersSocketCountsItsOwnNasEntriesAndAnswersFromItself() throws Exception {
        String secret = new String(SECRET, java.nio.charset.StandardCharsets.US_ASCII);
        io.radiusward.common.config.Config settings = io.radiusward.common.config.Config.of(java.util.Map.of(
                "virtual-server.harbour.accounting.port", "0",
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", secret,
                "nas.local.id", "1001",
                "nas.hotel.address", "127.0.0.1",
                "nas.hotel.secret", secret,
                "nas.hotel.id", "2002",
                "nas.hotel.virtual-server", "harbour"));
        VirtualServerStats counters = new VirtualServerStats(2);
        toCluster = ring();
        fromCluster = ring();
        agent = new UdpAgent(
                config(Duration.ZERO, 1024),
                NasRegistry.configured(settings),
                FORMATS,
                toCluster,
                fromCluster,
                stats,
                () -> clock[0]);
        VirtualServers servers = VirtualServers.from(settings, "127.0.0.1", 0, -1);
        agent.virtualServers(servers, counters, new VirtualServerDirectory(servers));
        agent.onStart();
        assertThat(agent.localPort(1)).isPositive().isNotEqualTo(agent.localPort(0));
        client = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0));
        client.configureBlocking(false);
        client.connect(new InetSocketAddress("127.0.0.1", agent.localPort(1))); // receives from that port only

        byte[] start = fixture("cisco", "start");
        send(start);
        List<Command> onHarbour = commands();
        assertThat(onHarbour).hasSize(1);
        assertThat(onHarbour.get(0).nasId())
                .as("harbour's entry for the address")
                .isEqualTo(2002);
        commit(onHarbour.get(0).correlationId(), Outcome.APPLIED);
        byte[] response = receive();
        assertThat(response).as("answered from harbour's socket").isNotNull();
        assertThat(verifiesAgainst(response, start)).isTrue();

        client.close();
        client = DatagramChannel.open().bind(new InetSocketAddress("127.0.0.1", 0));
        client.configureBlocking(false);
        client.connect(new InetSocketAddress("127.0.0.1", agent.localPort(0)));
        send(fixture("cisco", "stop"));
        Command onDefault = commands().get(0);
        assertThat(onDefault.nasId()).as("default's entry on default's port").isEqualTo(1001);
        assertThat(onHarbour.get(0).virtualServer())
                .as("its records name it (V4b)")
                .isEqualTo("harbour");
        assertThat(onDefault.virtualServer()).as("default's: empty").isEmpty();
        assertThat(onHarbour.get(0).userKey())
                .as("the same user name is another user on harbour (V3)")
                .isNotEqualTo(onDefault.userKey())
                .isNotZero();
        assertThat(counters.accounting(1)).isEqualTo(1);
        assertThat(counters.accounting(0)).isEqualTo(1);
        assertThat(counters.unknownNas(1)).isZero();
    }

    /** An entry whose secret was rotated: the fixtures' secret is now its previous one, accepted until {@code until}. */
    static NasRegistry rotatedRegistry(long untilMillis) {
        return NasRegistry.of(List.of(NasClient.builder("local", 1001)
                .network(0x7F000001, 32)
                .secret("the-new-secret".getBytes(java.nio.charset.StandardCharsets.US_ASCII))
                .messageAuthenticator(NasClient.MessageAuthenticatorPolicy.OPTIONAL)
                .build()
                .withPrevious(SECRET, untilMillis)));
    }

    @Test
    void aPreviousSecretIsAcceptedUntilItsEndAndTheAnswerIsSignedWithIt() throws Exception {
        NasRegistry registry = rotatedRegistry(System.currentTimeMillis() + 60_000);
        start(config(Duration.ZERO, 1024), registry);
        byte[] start = fixture("cisco", "start");
        send(start);
        List<Command> commands = commands();
        assertThat(commands)
                .as("signed with the previous secret, still accepted")
                .hasSize(1);
        commit(commands.get(0).correlationId(), Outcome.APPLIED);
        byte[] response = receive();
        assertThat(verifiesAgainst(response, start))
                .as("answered with the secret it came with")
                .isTrue();
        NasClient.PreviousSecret previous = registry.clients().iterator().next().previous();
        assertThat(previous.withPrevious()).isEqualTo(1);
        assertThat(previous.withCurrent()).isZero();
    }

    @Test
    void afterItsEndThePreviousSecretIsRefused() throws Exception {
        start(config(Duration.ZERO, 1024), rotatedRegistry(System.currentTimeMillis() - 1));
        send(fixture("cisco", "start"));
        assertThat(commands()).isEmpty();
        assertThat(stats.get(ServerStats.Counter.AUTHENTICATOR_FAILED)).isEqualTo(1);
    }
}

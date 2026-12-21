/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.radiusward.protocol.MessageHeaderDecoder;
import io.radiusward.protocol.MessageHeaderEncoder;
import io.radiusward.protocol.TacacsAccountingDecoder;
import io.radiusward.protocol.TacacsAccountingOutcome;
import io.radiusward.protocol.TacacsAccountingResultEncoder;
import io.radiusward.server.TacacsAgent.Counter;
import io.radiusward.tacacs.codec.AcctReply;
import io.radiusward.tacacs.codec.AuthorResponse;
import io.radiusward.tacacs.codec.Tacacs;
import io.radiusward.tacacs.codec.TacacsPacket;
import io.radiusward.tacacs.codec.TacacsStatus;
import io.radiusward.testing.Await;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.agrona.concurrent.AgentRunner;
import org.agrona.concurrent.SleepingMillisIdleStrategy;
import org.agrona.concurrent.UnsafeBuffer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * The {@link TacacsAccounting} service and the agent's session limits, with the test as the cluster: the refusals a
 * device gets when the server cannot take its record (no cluster, every pending slot taken, a record too long, every
 * session slot of the connection taken), the pending records sent again to a new leader, and the slots given back when
 * a connection closes with records in flight. The agent runs on its own thread, as in a server; the cluster ring is
 * read and answered here.
 */
class TacacsAccountingTest {

    private static final String KEY = "tac_plus_key";
    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    private TacacsClusterLink cluster;
    private TacacsAgent agent;
    private AgentRunner runner;

    @AfterEach
    void stop() {
        if (runner != null) {
            runner.close(); // closes the agent with it
        }
    }

    /**
     * A plain TACACS+ agent for the device {@code local} at 127.0.0.1; {@code pending} records may wait for the
     * cluster, {@code sessions} sessions may be open on one connection.
     */
    private void start(boolean withCluster, int pending, int sessions, TacacsAuthorizations authorizations) {
        cluster = withCluster ? new TacacsClusterLink() : null;
        agent = new TacacsAgent(
                config(0, pending, sessions),
                UdpAgentTest.registry(NasClient.MessageAuthenticatorPolicy.OPTIONAL),
                System::nanoTime,
                null,
                authorizations,
                cluster,
                1);
        runner = new AgentRunner(new SleepingMillisIdleStrategy(1), Throwable::printStackTrace, null, agent);
        AgentRunner.startOnThread(runner);
        Await.until(TIMEOUT, "the TACACS+ agent bound", agent::bound);
    }

    private static TacacsConfig config(int plainPort, int pending, int sessions) {
        return new TacacsConfig(
                true,
                "127.0.0.1",
                -1,
                plainPort,
                null,
                4,
                4,
                64 << 10,
                true,
                Duration.ofSeconds(10),
                1,
                Duration.ZERO,
                sessions,
                Duration.ofMinutes(2),
                Duration.ofMinutes(2), // the cluster never answers in these tests: the sessions wait
                TacacsConfig.Authorization.NONE,
                pending,
                Map.of("local", new TacacsConfig.Device(false, null, KEY.getBytes(StandardCharsets.US_ASCII))));
    }

    private TacacsTestClient device() throws Exception {
        return TacacsTestClient.plain(agent.localPort(false), KEY);
    }

    /** The accounting REPLY in {@code packet}: its status and server message. */
    private static Reply acctReply(byte[] packet, int session) {
        TacacsPacket p = header(packet, Tacacs.TYPE_ACCOUNTING, session);
        AcctReply r = new AcctReply();
        assertThat(r.wrap(new UnsafeBuffer(packet), p.bodyOffset(), p.bodyLength()))
                .isEqualTo(TacacsStatus.OK);
        return new Reply(
                r.status(),
                new UnsafeBuffer(packet).getStringWithoutLengthAscii(r.serverMessageOffset(), r.serverMessageLength()));
    }

    private static Reply authorResponse(byte[] packet, int session) {
        TacacsPacket p = header(packet, Tacacs.TYPE_AUTHORIZATION, session);
        AuthorResponse r = new AuthorResponse();
        assertThat(r.wrap(new UnsafeBuffer(packet), p.bodyOffset(), p.bodyLength()))
                .isEqualTo(TacacsStatus.OK);
        return new Reply(
                r.status(),
                new UnsafeBuffer(packet).getStringWithoutLengthAscii(r.serverMessageOffset(), r.serverMessageLength()));
    }

    private static TacacsPacket header(byte[] packet, int type, int session) {
        assertThat(packet).as("a reply").isNotNull();
        TacacsPacket p = new TacacsPacket();
        assertThat(p.wrapReply(new UnsafeBuffer(packet), 0, packet.length, 1 << 16))
                .isEqualTo(TacacsStatus.OK);
        assertThat(p.type()).isEqualTo(type);
        assertThat(p.sessionId()).isEqualTo(session);
        assertThat(p.sequenceNumber()).isEqualTo(2);
        return p;
    }

    private record Reply(int status, String message) {}

    /** The commands the agent wrote for the cluster so far, by correlation id, taken off the ring. */
    private List<Long> commands() {
        List<Long> seen = new ArrayList<>();
        MessageHeaderDecoder header = new MessageHeaderDecoder();
        TacacsAccountingDecoder command = new TacacsAccountingDecoder();
        cluster.toCluster.read((type, buffer, index, length) -> {
            assertThat(type).isEqualTo(TacacsClusterLink.COMMAND_MSG);
            command.wrapAndApplyHeader(buffer, index, header);
            seen.add(command.correlationId());
        });
        return seen;
    }

    /**
     * The commands that reach the cluster, until {@code count} have: kept across polls, since reading the ring takes
     * them out — a record that arrived on an earlier poll than the other is not lost.
     */
    private List<Long> awaitCommands(int count, String what) {
        List<Long> seen = new ArrayList<>();
        Await.until(TIMEOUT, what, () -> {
            seen.addAll(commands());
            return seen.size() >= count;
        });
        return seen;
    }

    /** Answers the command with {@code correlationId} as the cluster would, with {@code outcome}. */
    private void answer(long correlationId, TacacsAccountingOutcome outcome) {
        UnsafeBuffer out = new UnsafeBuffer(new byte[64]);
        TacacsAccountingResultEncoder result = new TacacsAccountingResultEncoder();
        result.wrapAndApplyHeader(out, 0, new MessageHeaderEncoder())
                .correlationId(correlationId)
                .outcome(outcome)
                .eventId(1);
        assertThat(cluster.fromCluster.write(
                        TacacsClusterLink.RESULT_MSG,
                        out,
                        0,
                        MessageHeaderEncoder.ENCODED_LENGTH + result.encodedLength()))
                .isTrue();
    }

    @Test
    void withoutAClusterEveryRecordGetsAnError() throws Exception {
        start(false, 16, 8, null);
        try (TacacsTestClient device = device()) {
            device.send(device.acctRequest(0x10, 0, "task_id=1"));
            Reply reply = acctReply(device.receive(), 0x10);
            assertThat(reply.status()).isEqualTo(Tacacs.ACCT_STATUS_ERROR);
            assertThat(reply.message()).isEqualTo("TACACS+ accounting is not available");
            assertThat(device.closedByServer())
                    .as("one session per connection without single-connect")
                    .isTrue();
        }
        assertThat(agent.pending()).isNull();
        assertThat(agent.get(false, Counter.ACCOUNTING)).isEqualTo(1);
    }

    @Test
    void aRecordLongerThanAPendingCommandGetsAnErrorAndKeepsNoSlot() throws Exception {
        start(true, 16, 8, null);
        String[] args = new String[40]; // 40 × (1 + 250) bytes: more than a pending command holds, under max.body
        for (int i = 0; i < args.length; i++) {
            args[i] = "arg" + i + "=" + "x".repeat(250 - ("arg" + i + "=").length());
        }
        try (TacacsTestClient device = device()) {
            device.send(device.acctRequest(0x20, 0, args));
            Reply reply = acctReply(device.receive(), 0x20);
            assertThat(reply.status()).isEqualTo(Tacacs.ACCT_STATUS_ERROR);
        }
        assertThat(agent.get(false, Counter.RECORD_TOO_LONG)).isEqualTo(1);
        assertThat(agent.pending().inUse()).isZero();
        assertThat(commands()).as("nothing went to the cluster").isEmpty();
    }

    @Test
    void whenEveryPendingSlotIsTakenARecordGetsAnErrorAndAClosingConnectionGivesItsSlotsBack() throws Exception {
        start(true, 1, 8, null);
        try (TacacsTestClient device = device()) {
            device.send(device.acctRequest(0x31, Tacacs.FLAG_SINGLE_CONNECT, "task_id=1"));
            Await.until(
                    TIMEOUT,
                    "the first record with the cluster",
                    () -> agent.pending().inUse() == 1);
            device.send(device.acctRequest(0x32, Tacacs.FLAG_SINGLE_CONNECT, "task_id=2"));
            Reply refused = acctReply(device.receive(), 0x32);
            assertThat(refused.status()).as("no slot for the second record").isEqualTo(Tacacs.ACCT_STATUS_ERROR);
            assertThat(agent.get(false, Counter.AUTH_BUSY)).isEqualTo(1);
            assertThat(commands())
                    .as("only the first record reached the cluster")
                    .hasSize(1);
        }
        Await.until(
                TIMEOUT,
                "the slot of the record in flight given back",
                () -> agent.pending().inUse() == 0);
        assertThat(agent.get(false, Counter.CONNECTIONS_CLOSED)).isEqualTo(1);
        assertThat(agent.openConnections()).isZero();
    }

    @Test
    void pendingRecordsAreSentAgainToANewLeaderAndAnsweredOnce() throws Exception {
        start(true, 16, 8, null);
        try (TacacsTestClient device = device()) {
            device.send(device.acctRequest(0x41, Tacacs.FLAG_SINGLE_CONNECT, "task_id=1"));
            device.send(device.acctRequest(0x42, Tacacs.FLAG_SINGLE_CONNECT, "task_id=2"));
            Await.until(
                    TIMEOUT,
                    "both records with the cluster",
                    () -> agent.pending().inUse() == 2);
            List<Long> first = awaitCommands(2, "both records in the ring");
            assertThat(first).hasSize(2);

            assertThat(cluster.fromCluster.write(TacacsClusterLink.NEW_LEADER_MSG, new UnsafeBuffer(new byte[1]), 0, 1))
                    .isTrue();
            List<Long> again = awaitCommands(2, "the records sent again");
            assertThat(again).as("the same commands, as kept").containsExactlyInAnyOrderElementsOf(first);

            answer(first.get(0), TacacsAccountingOutcome.APPLIED);
            answer(first.get(1), TacacsAccountingOutcome.DUPLICATE);
            Reply a = acctReply(device.receive(), 0x41);
            Reply b = acctReply(device.receive(), 0x42);
            assertThat(a.status()).isEqualTo(Tacacs.ACCT_STATUS_SUCCESS);
            assertThat(b.status()).as("a duplicate is a success too").isEqualTo(Tacacs.ACCT_STATUS_SUCCESS);
            assertThat(agent.pending().inUse()).isZero();

            answer(first.get(0), TacacsAccountingOutcome.APPLIED); // the old leader's answer, late
            Await.until(TIMEOUT, "the late answer counted as stale", () -> agent.staleReplies() == 1);
        }
        assertThat(agent.get(false, Counter.ACCOUNTED)).isEqualTo(1);
        assertThat(agent.get(false, Counter.ACCOUNTING_DUPLICATES)).isEqualTo(1);
    }

    @Test
    void aRecordTheClusterCannotTakeYetGetsAnErrorThatSaysWhy() throws Exception {
        start(true, 16, 8, null);
        try (TacacsTestClient device = device()) {
            device.send(device.acctRequest(0x51, Tacacs.FLAG_SINGLE_CONNECT, "task_id=1"));
            device.send(device.acctRequest(0x52, Tacacs.FLAG_SINGLE_CONNECT, "task_id=2"));
            List<Long> sent = awaitCommands(2, "both records with the cluster");
            answer(sent.get(0), TacacsAccountingOutcome.EXPORT_LAG);
            answer(sent.get(1), TacacsAccountingOutcome.UNSUPPORTED);
            Reply lag = acctReply(device.receive(), 0x51);
            Reply unsupported = acctReply(device.receive(), 0x52);
            assertThat(lag.status()).isEqualTo(Tacacs.ACCT_STATUS_ERROR);
            assertThat(lag.message()).isEqualTo("accounting paused: a required sink is behind");
            assertThat(unsupported.status()).isEqualTo(Tacacs.ACCT_STATUS_ERROR);
            assertThat(unsupported.message()).isEqualTo("TACACS+ accounting is not active in the cluster yet");
        }
        assertThat(agent.get(false, Counter.ACCOUNTING_EXPORT_LAG)).isEqualTo(1);
        assertThat(agent.get(false, Counter.ACCOUNTING_UNSUPPORTED)).isEqualTo(1);
    }

    @Test
    void theSessionsOfAConnectionAreLimitedForAccountingAndAuthorization() throws Exception {
        TacacsAuthorizations authorizations = new TacacsAuthorizations(4, 64 << 10); // no worker: requests wait
        start(true, 16, 1, authorizations);
        try (TacacsTestClient device = device()) {
            device.send(device.acctRequest(0x61, Tacacs.FLAG_SINGLE_CONNECT, "task_id=1"));
            Await.until(
                    TIMEOUT,
                    "the record with the cluster",
                    () -> agent.pending().inUse() == 1);
            device.send(device.acctRequest(0x62, Tacacs.FLAG_SINGLE_CONNECT, "task_id=2"));
            assertThat(acctReply(device.receive(), 0x62).status()).isEqualTo(Tacacs.ACCT_STATUS_ERROR);
            device.send(device.authorRequest(0x63, Tacacs.FLAG_SINGLE_CONNECT, "service=shell", "cmd="));
            assertThat(authorResponse(device.receive(), 0x63).status()).isEqualTo(Tacacs.AUTHOR_STATUS_ERROR);
        }
        assertThat(agent.get(false, Counter.SESSIONS_REFUSED)).isEqualTo(2);
        assertThat(authorizations.inUse())
                .as("no authorization request was queued")
                .isZero();
    }

    @Test
    void aPortInUseFailsTheStart() throws Exception {
        try (ServerSocket taken = new ServerSocket()) {
            taken.bind(new InetSocketAddress("127.0.0.1", 0));
            TacacsAgent unbound = new TacacsAgent(
                    config(taken.getLocalPort(), 16, 8),
                    UdpAgentTest.registry(NasClient.MessageAuthenticatorPolicy.OPTIONAL),
                    System::nanoTime,
                    null,
                    null,
                    null,
                    1);
            assertThatThrownBy(unbound::onStart)
                    .isInstanceOf(IllegalStateException.class)
                    .hasMessageStartingWith("cannot bind TACACS+ socket 127.0.0.1:" + taken.getLocalPort());
            assertThat(unbound.bound()).isFalse();
            assertThat(unbound.localPort(false)).isEqualTo(-1);
            unbound.onClose();
        }
    }

    /**
     * ADR 0074: a record names the virtual server whose listener the device reached, harbour's on its port and
     * default's (empty) on default's, so the sinks keep each tenant's administration apart.
     */
    @Test
    void aRecordNamesTheVirtualServerWhoseListenerTheDeviceReached() throws Exception {
        io.radiusward.common.config.Config config = io.radiusward.common.config.Config.of(java.util.Map.of(
                "tacacs.enabled", "true",
                "tacacs.plain.port", "0",
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", "radius-secret",
                "nas.local.tacacs.key", KEY,
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.tacacs.plain.port", "0",
                "nas.hotel.address", "127.0.0.1",
                "nas.hotel.secret", "hotel-secret",
                "nas.hotel.tacacs.key", "harbour-key"));
        config = config.with(java.util.Map.of("nas.hotel.virtual-server", "harbour"));
        VirtualServers servers = VirtualServers.from(config, "127.0.0.1", 0, -1);
        cluster = new TacacsClusterLink();
        agent = new TacacsAgent(
                TacacsConfig.from(config, "127.0.0.1"),
                NasRegistry.from(config),
                System::nanoTime,
                null,
                null,
                cluster,
                1,
                servers);
        runner = new AgentRunner(new SleepingMillisIdleStrategy(1), Throwable::printStackTrace, null, agent);
        AgentRunner.startOnThread(runner);
        Await.until(TIMEOUT, "the TACACS+ agent bound", agent::bound);
        int harbour = agent.localPort(servers.named("harbour").index(), false);
        try (TacacsTestClient hotel = TacacsTestClient.plain(harbour, "harbour-key");
                TacacsTestClient local = TacacsTestClient.plain(agent.localPort(false), KEY)) {
            hotel.send(hotel.acctRequest(0x61, 0, "task_id=1"));
            Await.until(TIMEOUT, "harbour's record for the cluster", () -> commandsSeen() == 1);
            local.send(local.acctRequest(0x62, 0, "task_id=2"));
            Await.until(TIMEOUT, "default's record for the cluster", () -> commandsSeen() == 2);
            assertThat(seen).as("the virtual server each command names").containsExactly("harbour", "");
            assertThat(readByVersion10)
                    .as("an exporter of schema version 10 reads both records' fields as the current one does")
                    .containsExactly(true, true);
        }
    }

    /** S4b: a virtual server and a device a reload adds; its records name it, not default. */
    @Test
    void aVirtualServerAReloadAddsIsNamedInItsDevicesRecords() throws Exception {
        java.util.Map<String, String> settings = new java.util.HashMap<>(java.util.Map.of(
                "tacacs.enabled", "true",
                "tacacs.plain.port", "0",
                "nas.local.address", "127.0.0.1",
                "nas.local.secret", "radius-secret",
                "nas.local.tacacs.key", KEY,
                "virtual-server.harbour.accounting.port", "0",
                "virtual-server.harbour.tacacs.plain.port", "0"));
        io.radiusward.common.config.Config config = io.radiusward.common.config.Config.of(settings);
        VirtualServers servers = VirtualServers.from(config, "127.0.0.1", 0, -1);
        NasRegistry registry = NasRegistry.from(config);
        cluster = new TacacsClusterLink();
        agent = new TacacsAgent(
                TacacsConfig.from(config, "127.0.0.1"), registry, System::nanoTime, null, null, cluster, 1, servers);
        runner = new AgentRunner(new SleepingMillisIdleStrategy(1), Throwable::printStackTrace, null, agent);
        AgentRunner.startOnThread(runner);
        Await.until(TIMEOUT, "the TACACS+ agent bound", agent::bound);

        // what a reload does: the registry, then the devices, then the virtual servers
        settings.put("virtual-server.marina.accounting.port", "0");
        settings.put("virtual-server.marina.tacacs.plain.port", "0");
        settings.put("nas.dock.address", "127.0.0.1");
        settings.put("nas.dock.secret", "dock-secret");
        settings.put("nas.dock.tacacs.key", "marina-key");
        settings.put("nas.dock.virtual-server", "marina");
        io.radiusward.common.config.Config reloaded = io.radiusward.common.config.Config.of(settings);
        VirtualServers next = VirtualServers.from(reloaded, "127.0.0.1", 0, -1, servers);
        NasRegistry fresh = NasRegistry.configured(reloaded, servers);
        registry.replace(fresh);
        agent.devices(agent.nextDevices(reloaded, fresh));
        agent.virtualServersChanged(next);
        int marina = next.named("marina").index();
        Await.until(TIMEOUT, "marina's listener open", () -> agent.localPort(marina, false) > 0);

        try (TacacsTestClient dock = TacacsTestClient.plain(agent.localPort(marina, false), "marina-key")) {
            dock.send(dock.acctRequest(0x63, 0, "task_id=3"));
            Await.until(TIMEOUT, "marina's record for the cluster", () -> commandsSeen() == 1);
            assertThat(seen).as("named by the virtual server the reload added").containsExactly("marina");
        }
    }

    private final List<String> seen = new ArrayList<>();
    private final List<Boolean> readByVersion10 = new ArrayList<>();

    /** Takes the commands written for the cluster off the ring, keeping the virtual server each names; how many. */
    private int commandsSeen() {
        MessageHeaderDecoder header = new MessageHeaderDecoder();
        TacacsAccountingDecoder command = new TacacsAccountingDecoder();
        io.radiusward.protocol.v10test.MessageHeaderDecoder oldHeader =
                new io.radiusward.protocol.v10test.MessageHeaderDecoder();
        io.radiusward.protocol.v10test.TacacsAccountingDecoder old =
                new io.radiusward.protocol.v10test.TacacsAccountingDecoder();
        cluster.toCluster.read((type, buffer, index, length) -> {
            command.wrapAndApplyHeader(buffer, index, header);
            byte[] user = new byte[command.userLength()]; // the variable fields in their order, up to the last
            command.getUser(user, 0, user.length);
            byte[] port = new byte[command.portLength()];
            command.getPort(port, 0, port.length);
            byte[] remote = new byte[command.remoteAddressLength()];
            command.getRemoteAddress(remote, 0, remote.length);
            byte[] arguments = new byte[command.argumentsLength()];
            command.getArguments(arguments, 0, arguments.length);
            seen.add(command.virtualServer());

            // rollout (ADR 0074): what an exporter of the release before reads of the same bytes
            old.wrapAndApplyHeader(buffer, index, oldHeader.wrap(buffer, index));
            byte[] oldUser = new byte[old.userLength()];
            old.getUser(oldUser, 0, oldUser.length);
            byte[] oldPort = new byte[old.portLength()];
            old.getPort(oldPort, 0, oldPort.length);
            byte[] oldRemote = new byte[old.remoteAddressLength()];
            old.getRemoteAddress(oldRemote, 0, oldRemote.length);
            byte[] oldArguments = new byte[old.argumentsLength()];
            old.getArguments(oldArguments, 0, oldArguments.length);
            readByVersion10.add(old.recordKeyHi() == command.recordKeyHi()
                    && old.recordKeyLo() == command.recordKeyLo()
                    && arguments.length > 0
                    && java.util.Arrays.equals(oldUser, user)
                    && java.util.Arrays.equals(oldPort, port)
                    && java.util.Arrays.equals(oldRemote, remote)
                    && java.util.Arrays.equals(oldArguments, arguments));
        });
        return seen.size();
    }
}

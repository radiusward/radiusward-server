/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * The proxies a reload replaced (ADR 0078): polled until their requests are answered, closed then, or at their deadline
 * when an answer never comes; and those a reload built that the agent never took are closed with it.
 */
class ProxyRetirementTest {

    /** A proxy with requests in flight that only the test answers. */
    private static final class Fake implements ProxyRetirement.Retirable {
        int inFlight;
        int polls;
        boolean closed;

        @Override
        public int poll(long nowNanos) {
            polls++;
            return 0;
        }

        @Override
        public int inFlight() {
            return inFlight;
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    @Test
    void aReplacedProxyIsPolledUntilItsRequestsAreAnsweredThenClosed() throws Exception {
        ProxyRetirement retiring = new ProxyRetirement();
        Fake answered = new Fake();
        answered.inFlight = 2;
        retiring.add(answered, 0, 10_000);
        retiring.poll(1_000);
        assertThat(answered.closed).as("two requests still waiting").isFalse();
        assertThat(answered.polls).isEqualTo(1);
        answered.inFlight = 0;
        retiring.poll(2_000);
        assertThat(answered.closed).as("answered: closed at once").isTrue();
        assertThat(retiring.isEmpty()).isTrue();
    }

    @Test
    void aReplacedProxyWhoseHomeServerNeverAnswersIsClosedAtItsDeadline() throws Exception {
        ProxyRetirement retiring = new ProxyRetirement();
        Fake silent = new Fake();
        silent.inFlight = 1;
        retiring.add(silent, 0, 5_000);
        retiring.poll(4_999);
        assertThat(silent.closed).as("before its deadline").isFalse();
        assertThat(retiring.size()).isEqualTo(1);
        retiring.poll(5_000);
        assertThat(silent.closed).as("its time is up, answer or not").isTrue();
        assertThat(retiring.size()).isZero();
        Fake later = new Fake();
        later.inFlight = 1;
        retiring.add(later, Long.MAX_VALUE - 10, 100); // nanoTime may be near the end of its range: it wraps
        retiring.poll(Long.MAX_VALUE - 20);
        assertThat(later.closed).isFalse();
        retiring.poll(Long.MIN_VALUE + 200);
        assertThat(later.closed).as("past its deadline across the wrap").isTrue();
    }

    @Test
    void everyOneIsClosedWhenTheAgentStops() {
        ProxyRetirement retiring = new ProxyRetirement();
        Fake a = new Fake();
        Fake b = new Fake();
        a.inFlight = 1;
        b.inFlight = 3;
        retiring.add(a, 0, 1_000_000);
        retiring.add(b, 0, 1_000_000);
        retiring.closeAll();
        assertThat(a.closed && b.closed).isTrue();
        assertThat(retiring.isEmpty()).isTrue();
    }

    @Test
    void proxiesAReloadBuiltThatTheAgentNeverTookAreClosedWithIt() throws Exception {
        AuthAgent agent = new AuthAgent(
                UdpAgentTest.config(Duration.ZERO, 1024),
                new AuthConfig(true, 0, 1, 64, 4096, Duration.ofMillis(1)),
                AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.REQUIRED),
                new AccessSlots(64),
                new AuthStats(),
                System::nanoTime);
        ProxyConfig config = ProxyConfig.from(io.radiusward.common.config.Config.of(Map.of(
                "proxy.enabled", "true",
                "home.a.address", "127.0.0.1:1812",
                "home.a.secret", "s",
                "pool.p.servers", "a",
                "realm.r.name", "partner.example",
                "realm.r.pool", "p")));
        Proxy built = new Proxy(config, agent, true);
        agent.open(built);
        int open = Proxy.openNow();
        agent.replaceProxies(built, new Proxy[] {built});
        agent.onClose(); // stopped before its next round took them
        assertThat(built.closed()).isTrue();
        assertThat(Proxy.openNow()).isEqualTo(open - 1);
    }

    @Test
    void aSecondReloadBeforeTheAgentsNextRoundKeepsTheFirstsProxiesOrClosesThem() throws Exception {
        AuthAgent agent = new AuthAgent(
                UdpAgentTest.config(Duration.ZERO, 1024),
                new AuthConfig(true, 0, 1, 64, 4096, Duration.ofMillis(1)),
                AuthAgentTest.registry(NasClient.MessageAuthenticatorPolicy.REQUIRED),
                new AccessSlots(64),
                new AuthStats(),
                System::nanoTime);
        ProxyConfig config = ProxyConfig.from(io.radiusward.common.config.Config.of(Map.of(
                "proxy.enabled", "true",
                "home.a.address", "127.0.0.1:1812",
                "home.a.secret", "s",
                "pool.p.servers", "a",
                "realm.r.name", "partner.example",
                "realm.r.pool", "p")));
        assertThat(agent.nextProxy()).as("none before any reload").isNull();
        Proxy first = new Proxy(config, agent, true);
        agent.open(first);
        int open = Proxy.openNow();
        agent.replaceProxies(first, new Proxy[] {first});
        assertThat(agent.proxy()).as("the agent has not taken it yet").isNull();
        assertThat(agent.nextProxy())
                .as("what a reload with the same settings keeps: the first reload's, not the agent's old one")
                .isSameAs(first);
        assertThat(agent.nextProxy(0)).isSameAs(first);
        assertThat(agent.nextProxy(5))
                .as("an index the swap has not: default's")
                .isSameAs(first);

        agent.replaceProxies(agent.nextProxy(), new Proxy[] {agent.nextProxy()}); // unchanged settings
        assertThat(first.closed()).as("kept by the second swap").isFalse();

        Proxy second = new Proxy(config, agent, true);
        agent.open(second);
        agent.replaceProxies(second, new Proxy[] {second}); // changed settings
        assertThat(first.closed())
                .as("opened, never used, replaced: closed, not leaked")
                .isTrue();
        assertThat(Proxy.openNow()).isEqualTo(open);
        assertThat(agent.nextProxy()).isSameAs(second);
        agent.onClose();
        assertThat(second.closed()).isTrue();
    }
}

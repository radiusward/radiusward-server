/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class EapConversationsTest {

    static EapConversations.Conversation conversation(String nas, long expires) {
        EapConversations.Conversation c = new EapConversations.Conversation(nas, "alice");
        c.expires = expires;
        return c;
    }

    @Test
    void aStateIsGoodForOneResponse() {
        EapConversations table = new EapConversations(10);
        EapConversations.Conversation c = conversation("nas", 1_000);
        byte[] state = table.put(c, 0);
        assertThat(state).hasSize(16);
        assertThat(table.take(state, "other", 10))
                .as("another NAS presenting it")
                .isNull();
        byte[] again = table.put(c, 0);
        assertThat(table.take(again, "nas", 10)).isSameAs(c);
        assertThat(table.take(again, "nas", 10)).as("used").isNull();
        assertThat(table.size()).isZero();
        assertThat(table.take(new byte[5], "nas", 10)).isNull();
    }

    @Test
    void expiredConversationsAreRefusedAndSweptWhenFull() {
        EapConversations table = new EapConversations(4);
        byte[] state = table.put(conversation("nas", 100), 0);
        assertThat(table.take(state, "nas", 100)).as("expired").isNull();
        for (int i = 0; i < 4; i++) {
            assertThat(table.put(conversation("nas", 100), 0)).isNotNull();
        }
        assertThat(table.put(conversation("nas", 1_000), 50))
                .as("full, nothing expired yet")
                .isNull();
        assertThat(table.put(conversation("nas", 1_000), 200))
                .as("the expired ones are swept")
                .isNotNull();
        assertThat(table.size()).isEqualTo(1);
    }

    @Test
    void expiredConversationsAreSweptAndHandedOutLiveOnesStay() {
        EapConversations table = new EapConversations(10);
        EapConversations.Conversation old = conversation("nas", 100);
        EapConversations.Conversation live = conversation("nas", 1_000);
        table.put(old, 0);
        byte[] state = table.put(live, 0);
        java.util.List<EapConversations.Conversation> abandoned = new java.util.ArrayList<>();
        table.sweepExpired(500, abandoned::add);
        assertThat(abandoned).containsExactly(old);
        assertThat(table.size()).isEqualTo(1);
        assertThat(table.take(state, "nas", 500)).as("the live one stays").isSameAs(live);
        table.sweepExpired(5_000, abandoned::add);
        assertThat(abandoned).as("nothing more").hasSize(1);
    }

    @Test
    void expiredConversationsTakenOutElsewhereAreStillHandedToTheSweep() {
        EapConversations table = new EapConversations(2);
        EapConversations.Conversation late = conversation("nas", 100);
        byte[] state = table.put(late, 0);
        assertThat(table.take(state, "nas", 200))
                .as("its device came back too late")
                .isNull();
        EapConversations.Conversation full = conversation("nas", 100);
        table.put(full, 0);
        table.put(conversation("nas", 1_000), 0);
        assertThat(table.put(conversation("nas", 1_000), 200))
                .as("the full table sweeps the expired one to make room")
                .isNotNull();
        java.util.List<EapConversations.Conversation> abandoned = new java.util.ArrayList<>();
        table.sweepExpired(300, abandoned::add);
        assertThat(abandoned).containsExactly(late, full);
        abandoned.clear();
        table.sweepExpired(300, abandoned::add);
        assertThat(abandoned).as("each once").isEmpty();
        assertThat(table.expiredDropped()).isZero();
    }

    @Test
    void atMostSoManyWaitForTheSweepTheRestAreCounted() {
        EapConversations table = new EapConversations(EapConversations.EXPIRED_MAX + 10);
        for (int i = 0; i < EapConversations.EXPIRED_MAX + 3; i++) {
            byte[] state = table.put(conversation("nas", 100), 0);
            table.take(state, "nas", 200);
        }
        assertThat(table.expiredDropped()).isEqualTo(3);
        int[] handed = {0};
        table.sweepExpired(300, c -> handed[0]++);
        assertThat(handed[0]).isEqualTo(EapConversations.EXPIRED_MAX);
        byte[] state = table.put(conversation("nas", 100), 0);
        table.take(state, "nas", 200);
        table.sweepExpired(300, c -> handed[0]++);
        assertThat(handed[0]).as("room again after the sweep").isEqualTo(EapConversations.EXPIRED_MAX + 1);
    }
}

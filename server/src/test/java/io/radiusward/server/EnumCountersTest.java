/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.common.management.JsonWriter;
import io.radiusward.common.management.PrometheusWriter;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class EnumCountersTest {

    enum Result {
        ACCEPTED,
        TIMED_OUT
    }

    @Test
    void countsByValueFromEveryKindOfWriter() throws Exception {
        EnumCounters<Result> counters = new EnumCounters<>(Result.class);
        counters.incrementSingleWriter(Result.ACCEPTED);
        counters.incrementSingleWriter(Result.ACCEPTED);
        counters.add(Result.ACCEPTED, -1);
        List<Thread> threads = new ArrayList<>();
        for (int t = 0; t < 4; t++) {
            threads.add(Thread.ofPlatform().start(() -> {
                for (int i = 0; i < 1000; i++) {
                    counters.increment(Result.TIMED_OUT);
                }
            }));
        }
        for (Thread t : threads) {
            t.join();
        }
        assertThat(counters.get(Result.ACCEPTED)).isEqualTo(1);
        assertThat(counters.get(Result.TIMED_OUT))
                .as("atomic from four threads")
                .isEqualTo(4000);
    }

    @Test
    void writesOneSampleAndOneFieldPerValueInLowerCase() {
        EnumCounters<Result> counters = new EnumCounters<>(Result.class);
        counters.increment(Result.TIMED_OUT);

        PrometheusWriter w = new PrometheusWriter().counter("x_total", "x");
        counters.write(w, "7");
        counters.write(w, "7", "home", "a");
        assertThat(w.finish())
                .contains("x_total{server=\"7\",result=\"accepted\"} 0")
                .contains("x_total{server=\"7\",result=\"timed_out\"} 1")
                .contains("x_total{server=\"7\",home=\"a\",result=\"timed_out\"} 1");

        JsonWriter json = new JsonWriter().object("packets");
        counters.write(json);
        assertThat(json.end().finish()).contains("\"accepted\":0").contains("\"timed_out\":1");
    }
}

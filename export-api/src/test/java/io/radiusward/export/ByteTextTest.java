/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.UUID;
import org.junit.jupiter.api.Test;

class ByteTextTest {

    /** The smallest subclass: what the base writes, nothing more. */
    static final class Text extends ByteText {
        Text() {
            super(4);
        }
    }

    @Test
    void numbersAndUuidsAreWrittenAsTheJdkWritesThem() {
        Text t = new Text();
        for (long n : new long[] {0, 7, -7, 1234567890123L, Long.MAX_VALUE, Long.MIN_VALUE}) {
            t.clear();
            t.digits(n);
            assertThat(t.toString()).isEqualTo(Long.toString(n));
        }
        UUID id = UUID.fromString("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0");
        t.clear();
        t.uuid(id.getMostSignificantBits(), id.getLeastSignificantBits());
        assertThat(t.toString()).isEqualTo(id.toString());
        assertThat(t.toByteArray()).hasSize(36);
    }

    @Test
    void aBufferGrownBeyondFourMebibytesIsLetGoAtClear() {
        Text t = new Text();
        t.put(new byte[5 << 20], 0, 5 << 20);
        assertThat(t.length()).isEqualTo(5 << 20);
        t.clear();
        assertThat(t.length()).isZero();
        assertThat(t.bytes()).as("small again").hasSize(4);
        t.put(new byte[1 << 20], 0, 1 << 20);
        t.clear();
        assertThat(t.bytes().length).as("a buffer of 1 MiB is kept").isGreaterThanOrEqualTo(1 << 20);
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;

import io.radiusward.auth.IdentityStore;
import io.radiusward.auth.IdentityStoreProvider;
import io.radiusward.auth.StoreUnavailableException;
import io.radiusward.auth.UserRecord;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** A store with the settings as typed: built, asked once for a user nobody has, closed (V6f). */
class StoreCheckTest {

    @TempDir
    Path dir;

    private final AtomicInteger closed = new AtomicInteger();
    private final AtomicReference<String> passwordSeen = new AtomicReference<>();

    private IdentityStore store(Lookup lookup) {
        return new IdentityStore() {
            @Override
            public Optional<UserRecord> lookup(String userName) throws StoreUnavailableException {
                return lookup.run(userName);
            }

            @Override
            public void close() {
                closed.incrementAndGet();
            }
        };
    }

    private interface Lookup {
        Optional<UserRecord> run(String user) throws StoreUnavailableException;
    }

    private final AuthPlugins plugins = AuthPlugins.stores(
            IdentityStoreProvider.of("reachable", context -> {
                passwordSeen.set(context.setting("password", ""));
                return store(user -> Optional.empty());
            }),
            IdentityStoreProvider.of(
                    "down",
                    context -> store(user -> {
                        throw new StoreUnavailableException("connection refused: db:5432");
                    })),
            IdentityStoreProvider.of(
                    "slow",
                    context -> store(user -> {
                        try {
                            Thread.sleep(5_000);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                        }
                        return Optional.empty();
                    })));

    @Test
    void aStoreThatAnswersIsReachedAndClosedAgain() {
        StoreCheck.Result r = StoreCheck.of(
                "staff", Map.of("type", "reachable", "url", "jdbc:x", "password", "s3cret"), null, plugins);
        assertThat(r.ok()).isTrue();
        assertThat(r.millis()).isNotNegative();
        assertThat(passwordSeen.get())
                .as("the password as typed reaches the store")
                .isEqualTo("s3cret");
        assertThat(closed.get()).as("nothing kept").isEqualTo(1);
    }

    @Test
    void aStoreThatCannotBeReachedSaysWhyInItsOwnWords() {
        StoreCheck.Result r = StoreCheck.of("staff", Map.of("type", "down"), null, plugins);
        assertThat(r.ok()).isFalse();
        assertThat(r.message()).isEqualTo("not reached: connection refused: db:5432");
        assertThat(closed.get()).isEqualTo(1);
    }

    @Test
    void aUsersFileIsReadOrNamedAsUnreadable() throws Exception {
        Path users = Files.writeString(dir.resolve("users"), "nemo Cleartext-Password := \"arctangent\"\n");
        assertThat(StoreCheck.of("local", Map.of("type", "file", "path", users.toString()), null, plugins)
                        .ok())
                .isTrue();
        StoreCheck.Result missing = StoreCheck.of(
                "local", Map.of("type", "file", "path", dir.resolve("none").toString()), null, plugins);
        assertThat(missing.ok()).isFalse();
        assertThat(missing.message())
                .as("named by its setting, without the prefix")
                .startsWith("path: ");
    }

    @Test
    void aStoreThatDoesNotAnswerIsGivenUpOn() {
        long start = System.nanoTime();
        StoreCheck.Result r = StoreCheck.of("staff", Map.of("type", "slow"), null, plugins, Duration.ofMillis(200));
        assertThat(r.ok()).isFalse();
        assertThat(r.message()).isEqualTo("no answer in 0.2 s");
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(3));
    }

    @Test
    void anUnknownTypeIsNamed() {
        StoreCheck.Result r = StoreCheck.of("staff", Map.of("type", "nope"), null, plugins);
        assertThat(r.ok()).isFalse();
        assertThat(r.message()).contains("nope");
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.auth.IdentityStore;
import io.radiusward.auth.StoreUnavailableException;
import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.radius.dictionary.Dictionary;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Whether an identity store opens and answers, with the settings as typed, before they are saved (ADR 0074, V6f): the
 * store is built as a reload builds it, asked for a user that does not exist, and closed. Nothing is kept or changed;
 * the user's absence is the answer expected, so only reaching the store counts.
 */
final class StoreCheck {

    /** How long a check waits for the store, a database or a directory that does not answer included. */
    static final Duration TIMEOUT = Duration.ofSeconds(10);

    /** The user asked for: one no store has, so only reaching the store counts. */
    static final String PROBE = "radiusward-store-check";

    /** The answer: reached in {@code millis}, or not, with why (the store's own words, never a password). */
    record Result(boolean ok, long millis, String message) {}

    private StoreCheck() {}

    /**
     * Store {@code name} of {@code settings} (its {@code auth.store.<name>.*} keys without the prefix: {@code type},
     * {@code url}, {@code password}, …) built with {@code plugins} and {@code dictionary}, asked once and closed.
     */
    static Result of(String name, Map<String, String> settings, Dictionary dictionary, AuthPlugins plugins) {
        return of(name, settings, dictionary, plugins, TIMEOUT);
    }

    /** As above, waiting {@code timeout}. */
    static Result of(
            String name, Map<String, String> settings, Dictionary dictionary, AuthPlugins plugins, Duration timeout) {
        Map<String, String> config = new LinkedHashMap<>();
        config.put("auth.stores", name);
        settings.forEach((k, v) -> config.put("auth.store." + name + "." + k, v));
        long start = System.nanoTime();
        ExecutorService thread = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "store-check");
            t.setDaemon(true);
            return t;
        });
        try {
            Future<Result> answer = thread.submit(() -> {
                try (AuthStores stores = AuthStores.from(Config.of(config), 1, dictionary, plugins)) {
                    IdentityStore store = stores.stores().get(name);
                    store.lookup(PROBE);
                    return new Result(true, (System.nanoTime() - start) / 1_000_000, "");
                } catch (StoreUnavailableException e) {
                    return new Result(false, 0, "not reached: " + e.getMessage());
                } catch (ConfigException e) {
                    String m = e.getMessage();
                    String own = "auth.store." + name + ".";
                    return new Result(false, 0, m.startsWith(own) ? m.substring(own.length()) : m);
                }
            });
            return answer.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            return new Result(false, 0, "no answer in " + timeout.toMillis() / 1000.0 + " s");
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            return new Result(
                    false, 0, cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Result(false, 0, "interrupted");
        } finally {
            thread.shutdownNow(); // a store still waiting is left to its own timeout
        }
    }
}

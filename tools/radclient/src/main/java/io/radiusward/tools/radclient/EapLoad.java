/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import io.radiusward.client.EapLogin;
import io.radiusward.client.EapResult;
import io.radiusward.client.RadiusClient;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;
import javax.net.ssl.SSLContext;

/**
 * EAP logins as load: {@code rate} logins a second for {@code duration} with the TLS-based methods (EAP-TLS, PEAP,
 * TTLS, TEAP), each a whole exchange of Access-Requests and Access-Challenges until the Accept or Reject. A login takes
 * several round trips, so {@code threads} run them side by side, each with its own client and socket, starting
 * logins at their share of the rate. With {@code resume}, each thread is one device that roams back: its later logins
 * resume its own session (fewer rounds, no key exchange), so all but each thread's first do; without, every login
 * makes a full handshake.
 */
final class EapLoad {

    /** The methods this load can run. */
    enum Method {
        EAP_TLS("eap-tls"),
        PEAP("peap"),
        TTLS("ttls"),
        TEAP("teap");

        final String option;

        Method(String option) {
            this.option = option;
        }

        /** {@code eap-tls}, {@code peap}, {@code ttls} or {@code teap}, in any case; {@code null} for another. */
        static Method parse(String name) {
            String n = name.trim().toLowerCase(Locale.ROOT);
            for (Method m : values()) {
                if (m.option.equals(n)) {
                    return m;
                }
            }
            return null;
        }
    }

    record Settings(
            List<InetSocketAddress> servers,
            byte[] secret,
            List<String> users,
            String password,
            List<Method> methods,
            int rate,
            Duration duration,
            Duration timeout,
            int retries,
            int threads,
            boolean resume,
            SSLContext tls,
            String certificateIdentity) {

        // a record with an array: compared and hashed by its contents, printed without the shared secret
        @Override
        public boolean equals(Object o) {
            return o instanceof Settings s
                    && servers.equals(s.servers)
                    && java.util.Arrays.equals(secret, s.secret)
                    && users.equals(s.users)
                    && password.equals(s.password)
                    && methods.equals(s.methods)
                    && rate == s.rate
                    && duration.equals(s.duration)
                    && timeout.equals(s.timeout)
                    && retries == s.retries
                    && threads == s.threads
                    && resume == s.resume
                    && tls == s.tls
                    && certificateIdentity.equals(s.certificateIdentity);
        }

        @Override
        public int hashCode() {
            return java.util.Objects.hash(
                    servers, java.util.Arrays.hashCode(secret), users, methods, rate, threads, resume);
        }

        @Override
        public String toString() {
            return "EapLoad.Settings[servers=" + servers + ", methods=" + methods + ", rate=" + rate + ", duration="
                    + duration + ", threads=" + threads + ", resume=" + resume + "]";
        }
    }

    record Result(
            long started,
            long accepted,
            long rejected,
            long failed,
            long resumed,
            double averageRounds,
            long p50Micros,
            long p99Micros) {}

    /** A login is slow above this: the benchmark's p99 limit. */
    static final long SLOW_MICROS = 500_000;

    /** Slow logins this early in the run are counted apart: a cold server (JIT, first handshakes), not a resend. */
    static final long EARLY_MICROS = 10_000_000;

    /**
     * The spread of the latencies, to tell why a p99 is high: how many logins were slow, how many of those started in
     * the run's first seconds, and how many took at least the timeout (so a request of theirs was sent again).
     */
    record Spread(long p90Micros, long p999Micros, long maxMicros, long slow, long slowEarly, long slowResent) {

        static Spread of(long[] latencies, long[] startOffsets, long timeoutMicros) {
            long[] sorted = latencies.clone();
            java.util.Arrays.sort(sorted);
            long slow = 0;
            long early = 0;
            long resent = 0;
            for (int i = 0; i < latencies.length; i++) {
                if (latencies[i] > SLOW_MICROS) {
                    slow++;
                    if (startOffsets[i] < EARLY_MICROS) {
                        early++;
                    }
                    if (latencies[i] >= timeoutMicros) {
                        resent++;
                    }
                }
            }
            return new Spread(
                    RequestPort.percentile(sorted, 90),
                    permille(sorted, 999),
                    sorted.length == 0 ? 0 : sorted[sorted.length - 1],
                    slow,
                    early,
                    resent);
        }

        /**
         * The p99 of the logins started after the first {@link #EARLY_MICROS}: the steady state, once this generator's
         * own JVM and first handshakes are warm (each benchmark step starts fresh generators); 0 when there are none.
         */
        static long steadyP99(long[] latencies, long[] startOffsets) {
            long[] steady = java.util.stream.IntStream.range(0, latencies.length)
                    .filter(i -> startOffsets[i] >= EARLY_MICROS)
                    .mapToLong(i -> latencies[i])
                    .sorted()
                    .toArray();
            return steady.length == 0 ? 0 : RequestPort.percentile(steady, 99);
        }

        static long steadyCount(long[] startOffsets) {
            return java.util.Arrays.stream(startOffsets)
                    .filter(o -> o >= EARLY_MICROS)
                    .count();
        }

        private static long permille(long[] sorted, int p) {
            return sorted.length == 0
                    ? 0
                    : sorted[Math.min(sorted.length - 1, (int) Math.ceil(p / 1000.0 * sorted.length) - 1)];
        }
    }

    private final Settings settings;
    private final PrintStream out;

    EapLoad(Settings settings, PrintStream out) {
        this.settings = settings;
        this.out = out;
    }

    Result run() throws InterruptedException {
        long start = System.nanoTime();
        long end = start + settings.duration().toNanos();
        long gapNanos = 1_000_000_000L / Math.max(1, settings.rate());
        AtomicLong nextStart = new AtomicLong(start);
        AtomicLong counter = new AtomicLong();
        Worker[] workers = new Worker[settings.threads()];
        Thread[] threads = new Thread[workers.length];
        for (int i = 0; i < workers.length; i++) {
            InetSocketAddress server =
                    settings.servers().get(i % settings.servers().size());
            workers[i] = new Worker(i, server, start, end, gapNanos, nextStart, counter);
            threads[i] = new Thread(workers[i], "eap-load-" + i);
            threads[i].setDaemon(true);
            threads[i].start();
        }
        for (Thread t : threads) {
            t.join();
        }
        long started = 0;
        long accepted = 0;
        long rejected = 0;
        long failed = 0;
        long rounds = 0;
        long resumed = 0;
        List<Long> latencies = new ArrayList<>();
        List<Long> startOffsets = new ArrayList<>();
        String firstFailure = null;
        for (Worker w : workers) {
            if (firstFailure == null) {
                firstFailure = w.firstFailure;
            }
            started += w.started;
            accepted += w.accepted;
            rejected += w.rejected;
            failed += w.failed;
            rounds += w.rounds;
            resumed += w.resumed;
            latencies.addAll(w.latencies);
            startOffsets.addAll(w.startOffsets);
        }
        long[] sorted = latencies.stream().mapToLong(Long::longValue).sorted().toArray();
        double seconds = (System.nanoTime() - start) / 1e9;
        Result result = new Result(
                started,
                accepted,
                rejected,
                failed,
                resumed,
                accepted + rejected == 0 ? 0 : (double) rounds / (accepted + rejected),
                RequestPort.percentile(sorted, 50),
                RequestPort.percentile(sorted, 99));
        out.printf(
                "eap: started %d, accepted %d, rejected %d, failed %d in %.1fs (%.0f logins/s, %d resumed, %d rounds"
                        + " on average); latency p50 %.1f ms, p99 %.1f ms%n",
                result.started(),
                result.accepted(),
                result.rejected(),
                result.failed(),
                seconds,
                (result.accepted() + result.rejected()) / seconds,
                result.resumed(),
                Math.round(result.averageRounds()),
                result.p50Micros() / 1000.0,
                result.p99Micros() / 1000.0);
        Spread spread = Spread.of(
                latencies.stream().mapToLong(Long::longValue).toArray(),
                startOffsets.stream().mapToLong(Long::longValue).toArray(),
                settings.timeout().toNanos() / 1000);
        out.printf(
                "eap: latency p90 %.1f ms, p99.9 %.1f ms, max %.1f ms; over %d ms %d (%d in the first %d s, %d waited for a"
                        + " resend)%n",
                spread.p90Micros() / 1000.0,
                spread.p999Micros() / 1000.0,
                spread.maxMicros() / 1000.0,
                SLOW_MICROS / 1000,
                spread.slow(),
                spread.slowEarly(),
                EARLY_MICROS / 1_000_000,
                spread.slowResent());
        long[] all = latencies.stream().mapToLong(Long::longValue).toArray();
        long[] offsets = startOffsets.stream().mapToLong(Long::longValue).toArray();
        out.printf(
                "eap: after the first %d s: p99 %.1f ms over %d logins%n",
                EARLY_MICROS / 1_000_000, Spread.steadyP99(all, offsets) / 1000.0, Spread.steadyCount(offsets));
        if (firstFailure != null) {
            out.println("eap: first failure: " + firstFailure);
        }
        return result;
    }

    /**
     * The login of number {@code n}: its method and user round-robin. With {@code resume}, the session cache's key is
     * the server's host and the thread's {@code device} number: the threads share one TLS context, and a JDK client
     * uses a TLS 1.3 session once (RFC 8446 §C.4), so with one key for all, two threads starting at the same moment
     * would find one ticket between them and one of them would make a full handshake.
     */
    private EapLogin login(long n, InetSocketAddress server, int device) {
        Method method = settings.methods().get((int) (n % settings.methods().size()));
        String user = settings.users()
                .get((int) ((n / settings.methods().size()) % settings.users().size()));
        EapLogin login = switch (method) {
            case EAP_TLS -> EapLogin.tls(settings.certificateIdentity(), null);
            case PEAP -> EapLogin.peap(user, settings.password());
            case TTLS -> EapLogin.ttls(user, settings.password());
            case TEAP -> EapLogin.teap(user, settings.password());
        };
        return settings.resume()
                ? login.tlsContext(settings.tls(), server.getHostString(), device + 1)
                : login.tlsContext(settings.tls(), null, -1);
    }

    /** Starts logins at the next free slot of the rate until the end, one at a time. */
    private final class Worker implements Runnable {
        private final int device;
        private final InetSocketAddress server;
        private final long runStart;
        private final long end;
        private final long gapNanos;
        private final AtomicLong nextStart;
        private final AtomicLong counter;
        final List<Long> latencies = new ArrayList<>();
        /** When each login of {@link #latencies} began, in microseconds after the run started. */
        final List<Long> startOffsets = new ArrayList<>();

        long started;
        long accepted;
        long rejected;
        long failed;
        long rounds;
        long resumed;
        String firstFailure;

        Worker(
                int device,
                InetSocketAddress server,
                long runStart,
                long end,
                long gapNanos,
                AtomicLong nextStart,
                AtomicLong counter) {
            this.device = device;
            this.server = server;
            this.runStart = runStart;
            this.end = end;
            this.gapNanos = gapNanos;
            this.nextStart = nextStart;
            this.counter = counter;
        }

        @Override
        public void run() {
            try (RadiusClient client = RadiusClient.udp(server, settings.secret())
                    .timeout(settings.timeout())
                    .retries(settings.retries())) {
                while (true) {
                    long slot = nextStart.getAndAdd(gapNanos);
                    long now = System.nanoTime();
                    if (slot >= end || now >= end) {
                        return;
                    }
                    if (slot > now) {
                        LockSupport.parkNanos(slot - now);
                    } else if (now - slot > RequestPorts.CATCH_UP_NANOS) {
                        nextStart.accumulateAndGet(now, Math::max); // behind: slots lost, not sent as one burst
                    }
                    long begun = System.nanoTime();
                    started++;
                    try {
                        EapResult r = client.eap(login(counter.getAndIncrement(), server, device));
                        if (r.accepted()) {
                            accepted++;
                        } else if (r.rejected()) {
                            rejected++;
                        } else {
                            failed++;
                            if (firstFailure == null) {
                                firstFailure = r.toString();
                            }
                        }
                        if (r.accepted() || r.rejected()) {
                            rounds += r.rounds();
                            resumed += r.resumed() ? 1 : 0;
                            latencies.add((System.nanoTime() - begun) / 1000);
                            startOffsets.add((begun - runStart) / 1000);
                        }
                    } catch (RuntimeException e) {
                        failed++; // no answer within the retries, or the exchange broke off
                        if (firstFailure == null) {
                            firstFailure = e.toString();
                        }
                    }
                }
            }
        }
    }
}

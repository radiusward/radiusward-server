/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.tools.radclient;

import io.radiusward.client.TacacsClient;
import io.radiusward.tacacs.codec.Tacacs;
import java.io.BufferedWriter;
import java.io.IOException;
import java.io.PrintStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;
import java.util.function.Supplier;

/**
 * {@code radclient tacacs load}: TACACS+ accounting as network devices send it (ADR 0070), for load tests and for
 * {@code admin verify-export --tacacs-ack-log}. Every task is a START, {@code watchdogs} WATCHDOGs and a STOP with its
 * own {@code task_id}, sent in that order over one of {@code connections} connections; a record that gets ERROR or
 * no answer is sent again, unchanged, as a device does, up to {@code retries} times. Every attempt goes to the ack log
 * ({@code task_id,index,record,acked,attempt,latency_ms}): what was acknowledged must be in the export once. The same
 * {@code --task-prefix} and {@code --start-time} send a run again unchanged: every record a duplicate.
 */
public final class TacacsLoad {

    public static final String ACK_LOG_HEADER = "task_id,index,record,acked,attempt,latency_ms";

    /** What to send, and where; {@code clients} opens a connection to the RADIUS server. */
    public record Settings(
            Supplier<TacacsClient> clients,
            String user,
            String taskPrefix,
            int tasks,
            int watchdogs,
            int connections,
            int rate,
            int retries,
            Path ackLog,
            long startTime) {

        /** Without a start time of its own: the run's start, in seconds since the epoch. */
        public Settings(
                Supplier<TacacsClient> clients,
                String user,
                String taskPrefix,
                int tasks,
                int watchdogs,
                int connections,
                int rate,
                int retries,
                Path ackLog) {
            this(clients, user, taskPrefix, tasks, watchdogs, connections, rate, retries, ackLog, 0);
        }
    }

    /** What a run did: records sent, acknowledged, never acknowledged, and the attempts in all. */
    public record Result(long records, long acknowledged, long failed, long attempts, long elapsedMs) {}

    private final Settings settings;
    private final AtomicInteger nextTask = new AtomicInteger();
    private final AtomicLong nextSendAt = new AtomicLong();
    private final AtomicLong acknowledged = new AtomicLong();
    private final AtomicLong failed = new AtomicLong();
    private final AtomicLong attempts = new AtomicLong();
    private final long interval;
    /** The records' {@code start_time}: the same in a run sent again, so its records are the same records. */
    private final long startTime;

    private BufferedWriter log;

    public TacacsLoad(Settings settings) {
        this.settings = settings;
        this.interval = settings.rate() <= 0 ? 0 : 1_000_000_000L / settings.rate();
        this.startTime = settings.startTime() > 0 ? settings.startTime() : System.currentTimeMillis() / 1000;
    }

    static int run(Options o, Supplier<TacacsClient> clients, PrintStream out) throws IOException {
        Settings settings = new Settings(
                clients,
                o.value("user", "load"),
                o.value("task-prefix", "load-" + System.currentTimeMillis()),
                positive(o, "tasks", 100),
                o.integer("watchdogs", 1),
                positive(o, "connections", 4),
                o.integer("rate", 0),
                o.retries(),
                o.path("ack-log"),
                startTime(o));
        if (settings.watchdogs() < 0) {
            throw new UsageException("--watchdogs: expected 0 or more");
        }
        Result r = new TacacsLoad(settings).run();
        out.println("records=" + r.records() + " acknowledged=" + r.acknowledged() + " failed=" + r.failed()
                + " attempts=" + r.attempts() + " elapsed_ms=" + r.elapsedMs() + " rate="
                + (r.elapsedMs() == 0 ? r.records() : r.records() * 1000 / r.elapsedMs()) + "/s");
        return r.failed() == 0 ? RadClient.EXIT_OK : RadClient.EXIT_TIMEOUT;
    }

    /** {@code --start-time}: seconds since the epoch; with {@code --task-prefix}, a run sent again unchanged. */
    private static long startTime(Options o) {
        String value = o.value("start-time");
        if (value == null) {
            return 0;
        }
        try {
            long seconds = Long.parseLong(value);
            if (seconds > 0) {
                return seconds;
            }
        } catch (NumberFormatException e) {
            // reported below
        }
        throw new UsageException("--start-time: seconds since the epoch, got " + value);
    }

    private static int positive(Options o, String key, int fallback) {
        int value = o.integer(key, fallback);
        if (value < 1) {
            throw new UsageException("--" + key + ": expected 1 or more");
        }
        return value;
    }

    /**
     * Records acknowledged so far, while {@link #run()} runs: for a test that injects a fault in the middle of a run
     * (the ack log is buffered and complete only once the run ends).
     */
    public long acknowledgedSoFar() {
        return acknowledged.get();
    }

    public Result run() throws IOException {
        long started = System.nanoTime();
        nextSendAt.set(started);
        try (BufferedWriter w =
                settings.ackLog() == null ? null : Files.newBufferedWriter(settings.ackLog(), StandardCharsets.UTF_8)) {
            log = w;
            if (w != null) {
                w.write(ACK_LOG_HEADER);
                w.newLine();
            }
            List<Thread> workers = new ArrayList<>();
            for (int i = 0; i < Math.min(settings.connections(), settings.tasks()); i++) {
                workers.add(Thread.ofPlatform().name("tacacs-load-" + i).start(this::work));
            }
            for (Thread t : workers) {
                try {
                    t.join();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IOException("interrupted", e);
                }
            }
        }
        long records = (long) settings.tasks() * (settings.watchdogs() + 2);
        return new Result(
                records, acknowledged.get(), failed.get(), attempts.get(), (System.nanoTime() - started) / 1_000_000);
    }

    /** One connection: whole tasks, one after another, so a task's records keep their order. */
    private void work() {
        TacacsClient client = null;
        try {
            for (int n = nextTask.getAndIncrement(); n < settings.tasks(); n = nextTask.getAndIncrement()) {
                String task = settings.taskPrefix() + "-" + n;
                int records = settings.watchdogs() + 2;
                for (int index = 0; index < records; index++) {
                    client = send(client, task, index, records);
                }
            }
        } finally {
            close(client);
        }
    }

    /** One record, sent again unchanged until acknowledged or out of retries; the client to go on with. */
    private TacacsClient send(TacacsClient client, String task, int index, int records) {
        int flags = index == 0
                ? Tacacs.ACCT_FLAG_START
                : index == records - 1 ? Tacacs.ACCT_FLAG_STOP : Tacacs.ACCT_FLAG_WATCHDOG;
        String[] args = arguments(task, index, records);
        for (int attempt = 1; attempt <= settings.retries() + 1; attempt++) {
            pace();
            attempts.incrementAndGet();
            if (client == null) {
                client = settings.clients().get();
            }
            long sent = System.nanoTime();
            boolean acked;
            try {
                acked = client.account(flags, settings.user(), args).status() == Tacacs.ACCT_STATUS_SUCCESS;
            } catch (IOException e) {
                close(client); // a timeout leaves the connection in an unknown state: a new one, as a device does
                client = null;
                acked = false;
            }
            write(task, index, name(flags), acked, attempt, (System.nanoTime() - sent) / 1_000_000);
            if (acked) {
                acknowledged.incrementAndGet();
                return client;
            }
        }
        failed.incrementAndGet();
        return client;
    }

    /** The record's arguments: fixed for the run, so a record sent again is the same record (the same key). */
    private String[] arguments(String task, int index, int records) {
        String id = "task_id=" + task;
        if (index == 0) {
            return new String[] {id, "service=shell", "start_time=" + startTime};
        }
        String elapsed = "elapsed_time=" + 60 * index;
        if (index == records - 1) {
            return new String[] {id, "service=shell", "stop_time=" + (startTime + 60 * index), elapsed};
        }
        return new String[] {id, "service=shell", elapsed};
    }

    static String name(int flags) {
        if ((flags & Tacacs.ACCT_FLAG_STOP) != 0) {
            return "stop";
        }
        return (flags & Tacacs.ACCT_FLAG_WATCHDOG) != 0 ? "watchdog" : "start";
    }

    /** At most {@code rate} records per second over all connections; 0: as fast as answers come. */
    private void pace() {
        if (interval == 0) {
            return;
        }
        long at = nextSendAt.getAndAdd(interval);
        for (long wait = at - System.nanoTime(); wait > 0; wait = at - System.nanoTime()) {
            LockSupport.parkNanos(wait);
        }
    }

    private void write(String task, int index, String record, boolean acked, int attempt, long latencyMs) {
        if (log == null) {
            return;
        }
        synchronized (this) {
            try {
                log.write(task + "," + index + "," + record + "," + (acked ? 1 : 0) + "," + attempt + "," + latencyMs);
                log.newLine();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }
    }

    private static void close(TacacsClient client) {
        if (client == null) {
            return;
        }
        try {
            client.close();
        } catch (IOException ignored) {
            // the connection is gone either way
        }
    }
}

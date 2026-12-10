/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.exporter;

import io.aeron.Aeron;
import io.aeron.archive.client.AeronArchive;
import io.radiusward.export.AccountingSink;
import io.radiusward.export.Batch;
import io.radiusward.export.FencedException;
import io.radiusward.export.SinkContext;
import io.radiusward.protocol.LeaseResult;
import java.time.Duration;
import java.util.concurrent.locks.LockSupport;
import org.agrona.CloseHelper;
import org.agrona.DirectBuffer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Exports one sink from this member (ADR 0017). Standby until the cluster grants this member the sink's
 * lease; then rebuilds the state-machine replica from the snapshot below the checkpoint, reads the committed
 * log, writes batches and renews the lease with each new checkpoint. A fenced write, a refused renewal or no
 * successful renewal for a lease timeout sends it back to standby.
 *
 * <p>The lease is renewed by its own thread, independent of the sink: a database that hangs on connect or write
 * must not let the lease expire (another member would only rebuild its replica for the same failure). Empty
 * batches (the log moved only through entries without rows, such as checkpoints) are written only on a timer;
 * otherwise every checkpoint would cause the next one.
 */
final class SinkRunner implements Runnable {

    private static final Logger LOG = LogManager.getLogger(SinkRunner.class);
    private static final Duration ACK_TIMEOUT = Duration.ofSeconds(3);
    private volatile Thread renewals;

    private final SinkConfig config;
    private final AccountingSink sink;
    private final SinkContext context;
    private final ExporterContext exporter;
    private final int streamBase;
    private LeaseClient lease; // made in run(), on the sink's Aeron client
    private LeaseClient renewalLease; // used by the renewal thread, started after it is set
    private final SinkStatus status;
    private volatile boolean running = true;

    private Aeron aeron;
    private volatile AeronArchive archive; // closed from a test with closeArchive()
    private ClusterLogReader reader;
    private StateMachineReplica replica;
    private BatchBuilder builder;
    private Batch pending;
    private boolean sinkOpen;
    private volatile boolean owner;
    private volatile long epoch;
    private volatile long durablePosition;
    private volatile long lastEventTime;
    private long batchStartedNs;
    private long nextRenewNs;
    private volatile long lastRenewedNs;
    private long backoffMs = ExportDecisions.RETRY_MIN_MS;
    private long nextFlushNs;

    /** The log entries to the replica, stopping a poll once the batch has its rows. */
    private final ClusterLogReader.Listener feed = new ClusterLogReader.Listener() {
        @Override
        public void onSessionMessage(long position, long timestamp, DirectBuffer buffer, int offset, int length) {
            replica.onSessionMessage(position, timestamp, buffer, offset, length);
        }

        @Override
        public void onTimer(long position, long correlationId, long timestamp) {
            replica.onTimer(position, correlationId, timestamp);
        }

        @Override
        public boolean full() {
            return builder.rows() >= config.batchRows();
        }
    };

    private volatile boolean leaseLost;
    private volatile LeaseClient.Ack pendingResync;

    SinkRunner(SinkConfig config, AccountingSink sink, SinkContext context, ExporterContext exporter, int streamBase) {
        this.config = config;
        this.sink = sink;
        this.context = context;
        this.exporter = exporter;
        this.streamBase = streamBase;
        this.status = new SinkStatus(config.name(), config.type());
    }

    SinkStatus status() {
        return status;
    }

    void stop() {
        running = false;
    }

    @Override
    public void run() {
        try {
            aeron = Aeron.connect(new Aeron.Context()
                    .aeronDirectoryName(exporter.aeronDir())
                    .errorHandler(LeaseClient.LOG_ERRORS)); // never Aeron's default, which exits the JVM
            lease = new LeaseClient(aeron, exporter.ingressEndpoints(), exporter.egressHost());
            renewalLease = new LeaseClient(aeron, exporter.ingressEndpoints(), exporter.egressHost());
            connectArchive();
            builder = new BatchBuilder(
                    config.name(), context.mode() == io.radiusward.export.StorageMode.SESSIONS_AND_EVENTS);
            renewals = new Thread(this::renewLoop, "exporter-" + config.name() + "-lease");
            renewals.setDaemon(true);
            renewals.start();
            while (running) {
                try {
                    if (archive == null) {
                        connectArchive();
                    }
                    if (owner && leaseLost) {
                        LOG.warn("sink {}: lease lost; another member exports it now", config.name());
                        loseLease();
                    }
                    LeaseClient.Ack resync = pendingResync;
                    if (owner && resync != null) {
                        LOG.warn(
                                "sink {}: resync to log position {}; restarting the export there",
                                config.name(),
                                resync.checkpoint());
                        loseLease();
                        becomeOwner(resync);
                    }
                    if (!sinkOpen) {
                        sink.open(context);
                        sinkOpen = true;
                        LOG.info("sink {} ({}) open", config.name(), config.type());
                    }
                    if (owner) {
                        exportStep();
                    } else {
                        standbyStep();
                    }
                    backoffMs = ExportDecisions.RETRY_MIN_MS;
                } catch (FencedException e) {
                    LOG.warn("sink {}: {}; another member exports it now", config.name(), e.getMessage());
                    loseLease();
                } catch (Exception e) {
                    status.error(e.toString());
                    LOG.error("sink {} failed, retrying in {} ms: {}", config.name(), backoffMs, e.toString());
                    closeSink();
                    if (archive != null && archive.state() != AeronArchive.State.CONNECTED) {
                        // this member cannot read the log any more: another one may export while it connects again
                        LOG.warn(
                                "sink {}: connection to the archive lost; stepping back to connect again",
                                config.name());
                        loseLease();
                        CloseHelper.quietCloseAll(reader, archive);
                        reader = null;
                        archive = null;
                    }
                    sleepMs(backoffMs);
                    backoffMs = ExportDecisions.nextRetry(backoffMs);
                }
            }
        } catch (RuntimeException e) {
            LOG.error("exporter for sink {} stopped", config.name(), e);
            status.error(e.toString());
        } finally {
            running = false;
            stopRenewals();
            loseLease();
            closeSink();
            CloseHelper.quietCloseAll(lease, renewalLease, reader, archive, aeron);
        }
    }

    /**
     * Connects to the member's archive, through which the log is read. A lost connection (the archive closed the
     * control session) leaves the client closed for good, so the export loop connects again with a new one.
     */
    private void connectArchive() {
        archive = AeronArchive.connect(new AeronArchive.Context()
                .aeron(aeron)
                .controlRequestChannel(exporter.archiveControlChannel())
                .controlRequestStreamId(AeronArchive.Configuration.localControlStreamId())
                .controlResponseChannel(exporter.archiveControlChannel()));
        reader = new ClusterLogReader(aeron, archive, exporter.clusterDir(), streamBase);
    }

    /** For tests: closes the archive client, as a lost connection to the archive leaves it. */
    void closeArchive() {
        AeronArchive a = archive;
        if (a != null) {
            a.close();
        }
    }

    /**
     * Waits for the renewal thread before its lease client is closed: otherwise a renewal under way could connect
     * again after the close, leaving an Aeron client behind the member's media driver.
     */
    private void stopRenewals() {
        Thread t = renewals;
        if (t == null) {
            return;
        }
        LockSupport.unpark(t);
        try {
            t.join(ACK_TIMEOUT.toMillis() + 1_000);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void standbyStep() throws Exception {
        long now = System.nanoTime();
        if (now >= nextRenewNs) {
            nextRenewNs = now + renewIntervalNs();
            LeaseClient.Ack ack =
                    lease.checkpoint(config, exporter.memberId(), epoch, durablePosition, lastEventTime, ACK_TIMEOUT);
            if (ack != null) {
                status.lease(ack.owner(), ack.epoch(), ack.checkpoint(), ack.detached());
                if (ack.result() == LeaseResult.GRANTED) {
                    becomeOwner(ack);
                    return;
                }
            }
        }
        sleepMs(100);
    }

    private void becomeOwner(LeaseClient.Ack ack) throws Exception {
        epoch = ack.epoch();
        // after a resync the cluster's checkpoint wins over the sink's own position (re-export from there)
        long start = ExportDecisions.startPosition(ack, ack.resync() ? -1 : sink.storedPosition());
        replica = StateMachineReplica.fromSnapshot(
                aeron, archive, exporter.clusterDir(), start, exporter.serviceSettings(), streamBase + 1, builder);
        builder.attach(replica, start);
        reader.open(replica.position());
        durablePosition = start;
        owner = true;
        lastRenewedNs = System.nanoTime();
        batchStartedNs = lastRenewedNs;
        status.owner(true, epoch, durablePosition);
        LOG.info(
                "sink {}: this member exports it now (epoch {}), from log position {} (snapshot at {})",
                config.name(),
                epoch,
                start,
                replica.position());
    }

    private void exportStep() throws Exception {
        long now = System.nanoTime();
        if (ExportDecisions.leaseStale(now, lastRenewedNs, config.leaseTimeoutMs())) {
            LOG.warn("sink {}: lease not renewed for {} ms; stepping back", config.name(), config.leaseTimeoutMs());
            loseLease();
            return;
        }
        if (pending != null) {
            writePending();
            return;
        }
        int fragments = 0;
        if (builder.rows() < config.batchRows()) {
            fragments = reader.poll(feed, 256);
            if (fragments > 0 && builder.rows() > 0 && batchStartedNs == 0) {
                batchStartedNs = now;
            }
        }
        boolean timer = now >= nextFlushNs;
        if (timer) {
            nextFlushNs = now + renewIntervalNs();
        }
        ExportDecisions.Flush flush = ExportDecisions.flush(
                builder.rows(),
                config.batchRows(),
                batchStartedNs == 0 ? 0 : now - batchStartedNs,
                config.batchLingerMs() * 1_000_000L,
                timer,
                builder.hasProgress());
        if (flush != ExportDecisions.Flush.NONE) {
            // BATCH: full or lingered; EMPTY: moves the stored position past entries without rows
            pending = builder.take(epoch);
            batchStartedNs = 0;
            writePending();
            return;
        }
        if (fragments == 0) {
            LockSupport.parkNanos(1_000_000);
        }
    }

    private void writePending() throws Exception {
        long started = System.nanoTime();
        sink.write(pending);
        status.batchWritten(
                pending.events().size()
                        + pending.sessions().size()
                        + pending.tacacs().size(),
                System.nanoTime() - started);
        durablePosition = pending.toPosition();
        if (pending.lastEventTime() > 0) {
            lastEventTime = pending.lastEventTime();
            status.lastEventTime(lastEventTime);
        }
        pending = null;
        renew();
    }

    private void renew() {
        long now = System.nanoTime();
        nextRenewNs = now + renewIntervalNs();
        LeaseClient.Ack ack =
                lease.checkpoint(config, exporter.memberId(), epoch, durablePosition, lastEventTime, ACK_TIMEOUT);
        switch (ExportDecisions.renewal(ack, epoch)) {
            case NO_ANSWER -> {} // election?; retried on the next tick, stepping back after a lease timeout
            case LOST -> {
                status.lease(ack.owner(), ack.epoch(), ack.checkpoint(), ack.detached());
                LOG.warn("sink {}: lease refused, member {} exports it now", config.name(), ack.owner());
                loseLease();
            }
            case RESYNC -> {
                status.lease(ack.owner(), ack.epoch(), ack.checkpoint(), ack.detached());
                pendingResync = ack; // handled by the export loop
            }
            case KEEP -> {
                status.lease(ack.owner(), ack.epoch(), ack.checkpoint(), ack.detached());
                epoch = ack.epoch();
                lastRenewedNs = now;
                status.owner(true, epoch, durablePosition);
            }
        }
    }

    /** Renews the lease every third of its timeout while this member owns the sink, whatever the sink does. */
    private void renewLoop() {
        while (running) {
            if (owner && pendingResync == null && !leaseLost) {
                LeaseClient.Ack ack = renewalLease.checkpoint(
                        config, exporter.memberId(), epoch, durablePosition, lastEventTime, ACK_TIMEOUT);
                if (ack != null && owner) {
                    status.lease(ack.owner(), ack.epoch(), ack.checkpoint(), ack.detached());
                    switch (ExportDecisions.renewal(ack, epoch)) {
                        case LOST -> leaseLost = true;
                        case RESYNC -> pendingResync = ack;
                        case KEEP -> {
                            epoch = ack.epoch();
                            lastRenewedNs = System.nanoTime();
                        }
                        case NO_ANSWER -> {}
                    }
                }
            }
            sleepMs(renewIntervalNs() / 1_000_000);
        }
    }

    private long renewIntervalNs() {
        return config.leaseTimeoutMs() * 1_000_000L / 3;
    }

    private void loseLease() {
        if (owner) {
            status.owner(false, epoch, durablePosition);
        }
        owner = false;
        leaseLost = false;
        pendingResync = null;
        pending = null;
        replica = null;
        if (reader != null) {
            reader.close();
        }
    }

    private void closeSink() {
        if (sinkOpen) {
            sink.close();
            sinkOpen = false;
        }
    }

    private static void sleepMs(long ms) {
        LockSupport.parkNanos(ms * 1_000_000L);
    }
}

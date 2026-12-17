/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.cluster.node;

import io.aeron.cluster.ClusterBackup;
import io.aeron.cluster.RecordingLog;
import io.radiusward.common.config.Config;
import io.radiusward.common.config.ConfigException;
import io.radiusward.common.management.Health;
import io.radiusward.common.management.JsonWriter;
import io.radiusward.common.management.JvmMetrics;
import io.radiusward.common.management.PrometheusWriter;
import java.io.File;
import java.time.Duration;
import java.util.List;
import java.util.Locale;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * A continuous backup of the cluster outside it (ADR 0065): Aeron's {@link ClusterBackup} keeps the latest snapshot
 * and the live log of the members in its own data directory, in a member's layout, so {@link ClusterRestore} can make
 * any member — or all three after a lost quorum — from it. It is not a member: it takes no part in elections and the
 * cluster runs the same without it.
 *
 * <p>The members purge their log below their second-latest snapshot without waiting for it (ADR 0014). A backup that
 * fell behind that — stopped or slow across two snapshots — cannot replay from where it stopped, and Aeron's backup
 * would ask for that position forever. It starts again instead: the copy it had is moved to
 * {@code <dataDir>.previous}, a new one takes the latest snapshot and the live log from there, and the previous copy is
 * deleted once the new one is ready, so a restore always has one (ADR 0065).
 */
public final class ClusterBackupNode implements AutoCloseable {

    private static final Logger LOG = LogManager.getLogger(ClusterBackupNode.class);

    /**
     * Settings of the backup process.
     *
     * @param members the cluster members' hosts, as {@code cluster.members}
     * @param basePort the cluster's {@code cluster.base.port}
     * @param host the address the members reach the backup at
     * @param port the first of the backup's four ports: consensus, catch-up, archive control, archive replication
     * @param dataDir where the copy is kept, in a member's layout ({@code archive/}, {@code cluster/})
     * @param source the member the backup copies from
     * @param interval how often to look for a newer snapshot
     */
    public record Settings(
            List<String> members,
            int basePort,
            String host,
            int port,
            File dataDir,
            String aeronDir,
            ClusterBackup.SourceType source,
            Duration interval,
            int fileSyncLevel,
            int segmentLength) {

        public static Settings from(Config config) {
            String source = config.string("backup.source", "follower").toUpperCase(Locale.ROOT);
            ClusterBackup.SourceType type;
            try {
                type = ClusterBackup.SourceType.valueOf(source);
            } catch (IllegalArgumentException e) {
                throw new ConfigException("backup.source: follower, leader or any, not " + source);
            }
            return new Settings(
                    config.list("cluster.members", List.of("localhost", "localhost", "localhost")),
                    config.port("cluster.base.port", 9000),
                    config.string("backup.host", "localhost"),
                    config.port("backup.port", 9900),
                    new File(config.string("backup.data.dir", ".local/data/backup")),
                    config.string(
                            "backup.aeron.dir",
                            new File(System.getProperty("java.io.tmpdir"), "radiusward-backup").getPath()),
                    type,
                    config.duration("backup.interval", Duration.ofMinutes(30)),
                    config.integer("archive.file.sync.level", 2),
                    (int) config.bytes("archive.segment.length", 128L << 20));
        }

        String consensusEndpoints() {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < members.size(); i++) {
                if (i > 0) {
                    sb.append(',');
                }
                sb.append(members.get(i))
                        .append(':')
                        .append(basePort + ClusterNodeConfig.PORTS_PER_NODE * i + ClusterNodeConfig.CONSENSUS_OFFSET);
            }
            return sb.toString();
        }
    }

    private final Settings settings;
    private volatile BackupProcess process; // replaced when it starts again

    private ClusterBackupNode(Settings settings) {
        this.settings = settings;
        this.process = start(settings, this::onError);
        this.supervisor = java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "backup-supervisor");
            t.setDaemon(true);
            return t;
        });
        supervisor.scheduleWithFixedDelay(this::supervise, 1, 1, java.util.concurrent.TimeUnit.SECONDS);
    }

    public static ClusterBackupNode launch(Settings s) {
        LOG.info("backing up cluster {} into {} (from a {})", s.consensusEndpoints(), s.dataDir(), s.source());
        return new ClusterBackupNode(s);
    }

    private final java.util.concurrent.ScheduledExecutorService supervisor;
    /** Set when the members no longer hold the log from where the backup stands: it must start again. */
    private volatile boolean purgedPast;

    private final java.util.concurrent.atomic.AtomicLong restarts = new java.util.concurrent.atomic.AtomicLong();

    /** Aeron's backup reports the purged position as a replay it cannot start; anything else is only logged. */
    private void onError(Throwable t) {
        LOG.warn("backup: {}", t.toString());
        String message = String.valueOf(t.getMessage());
        if (message.contains("is less than recording start position") || message.contains("INVALID_POSITION")) {
            purgedPast = true;
        }
    }

    /** Starts the backup again from the latest snapshot when it fell behind the purge; drops the previous copy after. */
    private synchronized void supervise() {
        try {
            File previous = previous(settings.dataDir());
            if (purgedPast) {
                purgedPast = false;
                restarts.incrementAndGet();
                LOG.warn(
                        "backup: the members purged their log past this backup's position; starting again from the"
                                + " latest snapshot, the copy so far kept in {} until the new one is ready",
                        previous);
                process.close();
                deleteTree(previous);
                if (!settings.dataDir().renameTo(previous)) {
                    throw new IllegalStateException("cannot move " + settings.dataDir() + " to " + previous);
                }
                process = start(settings, this::onError);
            } else if (previous.exists() && ready().up()) {
                deleteTree(previous);
                LOG.info("backup: ready again from the latest snapshot; previous copy {} deleted", previous);
            }
        } catch (RuntimeException e) {
            LOG.warn("backup: supervising failed, tried again in a second: {}", e.toString());
        }
    }

    static File previous(File dataDir) {
        return new File(dataDir.getPath() + ".previous");
    }

    private static void deleteTree(File file) {
        if (!file.exists()) {
            return;
        }
        try (java.util.stream.Stream<java.nio.file.Path> files = java.nio.file.Files.walk(file.toPath())) {
            files.sorted(java.util.Comparator.reverseOrder())
                    .forEach(p -> p.toFile().delete());
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /** Times the backup started again because the members purged past it. */
    public long restarts() {
        return restarts.get();
    }

    private static BackupProcess start(Settings s, org.agrona.ErrorHandler errorHandler) {
        return BackupProcess.launch(
                s.dataDir(),
                s.aeronDir(),
                1_000_000, // an archive id apart from the members'
                new BackupProcess.Endpoints(s.host(), s.port(), s.port() + 1, s.port() + 2, s.port() + 3),
                s.consensusEndpoints(),
                s.source(),
                s.interval(),
                s.fileSyncLevel(),
                s.segmentLength(),
                errorHandler);
    }

    public ClusterBackup.State state() {
        return process.state();
    }

    /** Position of the cluster's log the backup has recorded; -1 before it records one. */
    public long liveLogPosition() {
        return process.liveLogPosition();
    }

    /** The latest snapshot the backup holds; {@code null} before the first. */
    public RecordingLog.Entry latestSnapshot() {
        return BackupProcess.latestSnapshot(process.clusterDir());
    }

    public File dataDir() {
        return settings.dataDir();
    }

    public Health health() {
        return Health.up("backup " + state());
    }

    /** Ready while it records the live log and holds a snapshot: a restore from it would work now. */
    public Health ready() {
        ClusterBackup.State state = state();
        if (state != ClusterBackup.State.BACKING_UP) {
            return Health.down("backup " + state);
        }
        RecordingLog.Entry snapshot = latestSnapshot();
        if (snapshot == null) {
            return Health.down("no snapshot yet: the cluster has not taken one");
        }
        return Health.up("backing up, snapshot at " + snapshot.logPosition + ", live log at " + liveLogPosition());
    }

    public String stateJson() {
        RecordingLog.Entry snapshot = latestSnapshot();
        return new JsonWriter()
                .field("component", "cluster-backup")
                .field("state", state().name())
                .field("liveLogPosition", liveLogPosition())
                .field("snapshotLogPosition", snapshot == null ? -1 : snapshot.logPosition)
                .field("snapshotTimestamp", snapshot == null ? -1 : snapshot.timestamp)
                .field("dataDir", settings.dataDir().getPath())
                .finish();
    }

    public String metrics() {
        PrometheusWriter w = new PrometheusWriter();
        ClusterBackup.State current = state();
        w.gauge("radiusward_backup_state", "1 for the state the cluster backup is in (BACKING_UP once it records)");
        for (ClusterBackup.State st : ClusterBackup.State.values()) {
            w.sample(st == current ? 1 : 0, "state", st.name().toLowerCase(Locale.ROOT));
        }
        w.gauge("radiusward_backup_live_log_position_bytes", "Position of the cluster's log the backup has recorded")
                .sample(liveLogPosition());
        RecordingLog.Entry snapshot = latestSnapshot();
        w.gauge("radiusward_backup_snapshot_log_position_bytes", "Log position of the latest snapshot in the backup")
                .sample(snapshot == null ? -1 : snapshot.logPosition);
        w.gauge("radiusward_backup_snapshot_timestamp_seconds", "When the latest snapshot in the backup was taken")
                .sample(snapshot == null ? 0 : snapshot.timestamp / 1000.0);
        w.counter(
                        "radiusward_backup_restarts_total",
                        "Times the backup started again from the latest snapshot: the members had purged past it")
                .sample(restarts.get());
        w.counter("radiusward_log_messages_dropped_total", "Log messages dropped because the logging ring was full")
                .sample(io.radiusward.common.logging.NonBlockingQueueFullPolicy.dropped());
        JvmMetrics.write(w);
        return w.finish();
    }

    @Override
    public void close() {
        supervisor.shutdownNow();
        synchronized (this) {
            process.close();
        }
        LOG.info("backup stopped");
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.cluster.node;

import io.aeron.archive.client.AeronArchive;
import io.aeron.cluster.RecordingLog;
import io.radiusward.cluster.service.ServiceStats;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.TreeSet;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Purges this member's copy of the cluster log (ADR 0014): after a snapshot, everything below
 * {@code min(second-latest snapshot, the snapshot below the slowest required sink's checkpoint, slowest member)}
 * rounded down to an archive segment boundary, plus snapshot recordings older than the first two of these
 * ({@link #bounds}). Each member purges only
 * its own archive; the inputs come from the replicated state, so every member computes the same bound.
 */
final class LogPurger {

    private static final Logger LOG = LogManager.getLogger(LogPurger.class);

    /** What one run did; {@code reason} says what bounded it. */
    record Result(long floor, long newStart, long segmentsPurged, int snapshotRecordingsPurged, String reason) {}

    /**
     * What a purge keeps.
     *
     * @param log the log is kept from here (before rounding down to a segment)
     * @param snapshots snapshot recordings at or above this position are kept
     */
    record Bounds(long log, long snapshots, String reason) {}

    /**
     * The bounds for snapshots at {@code snapshotPositions} (two or more), the slowest required sink's checkpoint
     * ({@code Long.MAX_VALUE} without one) and the slowest member's position.
     *
     * <p>A member recovers from its latest snapshot, and the one before is kept for one that is damaged. An exporter
     * that takes over a sink starts at the sink's checkpoint: it loads the latest snapshot at or below it and reads
     * the log from that snapshot on, so that snapshot and the log after it are kept as well, however far behind the
     * sink is. With no snapshot at or below the checkpoint the exporter reads the log from its start: nothing of the
     * log is purged then.
     */
    static Bounds bounds(java.util.NavigableSet<Long> snapshotPositions, long exportFloor, long memberFloor) {
        long secondLatest = snapshotPositions.lower(snapshotPositions.last());
        long exporter = Long.MAX_VALUE;
        if (exportFloor != Long.MAX_VALUE) {
            Long below = snapshotPositions.floor(exportFloor);
            exporter = below == null ? 0 : below;
        }
        long snapshots = Math.min(secondLatest, exporter);
        long log = Math.min(snapshots, memberFloor);
        String reason = log == secondLatest
                ? "second-latest snapshot"
                : log == exporter ? "slowest required sink" : "slowest member";
        return new Bounds(log, snapshots, reason);
    }

    private final File clusterDir;
    private final int memberCount;
    private final boolean dryRun;

    LogPurger(File clusterDir, int memberCount, boolean dryRun) {
        this.clusterDir = clusterDir;
        this.memberCount = memberCount;
        this.dryRun = dryRun;
    }

    Result purge(AeronArchive archive, ServiceStats stats) {
        long logRecording;
        TreeSet<Long> snapshotPositions = new TreeSet<>();
        List<long[]> snapshotRecordings = new ArrayList<>(); // {recordingId, logPosition}
        try (RecordingLog recordingLog = new RecordingLog(clusterDir, false)) {
            logRecording = recordingLog.findLastTermRecordingId();
            for (RecordingLog.Entry e : recordingLog.entries()) {
                if (e.isValid && e.type == RecordingLog.ENTRY_TYPE_SNAPSHOT) {
                    snapshotPositions.add(e.logPosition);
                    snapshotRecordings.add(new long[] {e.recordingId, e.logPosition});
                }
            }
        }
        if (snapshotPositions.size() < 2 || logRecording < 0) {
            return new Result(0, 0, 0, 0, "fewer than two snapshots");
        }
        Bounds bounds = bounds(snapshotPositions, stats.exportFloor(), stats.memberFloor(memberCount));
        long floor = bounds.log();
        String reason = bounds.reason();

        long[] descriptor = new long[3]; // startPosition, segmentFileLength, termBufferLength
        if (archive.listRecording(
                        logRecording,
                        (cs,
                                c,
                                id,
                                st,
                                sp,
                                startPosition,
                                stopPosition,
                                it,
                                segment,
                                term,
                                mtu,
                                session,
                                stream,
                                stripped,
                                original,
                                source) -> {
                            descriptor[0] = startPosition;
                            descriptor[1] = segment;
                            descriptor[2] = term;
                        })
                == 0) {
            return new Result(floor, 0, 0, 0, "log recording " + logRecording + " not found");
        }
        long newStart = floor <= descriptor[0]
                ? descriptor[0]
                : AeronArchive.segmentFileBasePosition(descriptor[0], floor, (int) descriptor[2], (int) descriptor[1]);
        long segments = 0;
        int snapshots = 0;
        if (dryRun) {
            LOG.info("log purge (dry run): would purge the log below {} (floor {}: {})", newStart, floor, reason);
            return new Result(floor, newStart, 0, 0, reason + " (dry run)");
        }
        if (newStart > descriptor[0]) {
            segments = archive.purgeSegments(logRecording, newStart);
        }
        for (long[] snapshot : snapshotRecordings) {
            if (snapshot[1] < bounds.snapshots()) {
                try {
                    archive.purgeRecording(snapshot[0]);
                    snapshots++;
                } catch (RuntimeException e) {
                    // already gone (purged by an earlier run); the recording log keeps the stale entry
                }
            }
        }
        if (segments > 0 || snapshots > 0) {
            LOG.info(
                    "log purged below {} ({} segment(s), {} old snapshot recording(s)); bounded by the {}",
                    newStart,
                    segments,
                    snapshots,
                    reason);
        }
        return new Result(floor, newStart, segments, snapshots, reason);
    }
}

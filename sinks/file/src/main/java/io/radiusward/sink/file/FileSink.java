/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.file;

import io.radiusward.export.AccountingSink;
import io.radiusward.export.Attributes;
import io.radiusward.export.Batch;
import io.radiusward.export.ExportEvent;
import io.radiusward.export.ExportJson;
import io.radiusward.export.FencedException;
import io.radiusward.export.JsonBytes;
import io.radiusward.export.SessionSnapshot;
import io.radiusward.export.SinkContext;
import io.radiusward.export.StorageMode;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;

/**
 * Writes JSON lines ({@link io.radiusward.export.ExportJson}: {@code {"type":"event",...}} and {@code {"type":"session",...}}) to
 * {@code <dir>/<sink>-m<member>-<position>.jsonl}, rotated at {@code max.file.size}.
 *
 * <p>Transactional on this member: after the data is fsynced, {@code <sink>.position} records position, epoch,
 * file and length (written to a temporary file, fsynced, renamed). On open the active file is truncated to the
 * recorded length, so a batch is either completely in the file or not at all. Files land on whichever member
 * holds the sink's lease; after a lease moves, the new member's files may repeat the last batches of the old
 * one — consumers deduplicate by {@code event_id} and keep the session with the highest {@code version}.
 *
 * <p>Settings: {@code dir} (required), {@code mode} ({@code sessions} | {@code sessions+events}),
 * {@code max.file.size} (bytes, default 256 MiB).
 */
public final class FileSink implements AccountingSink {

    private SinkContext context;
    private Attributes attributes;
    /** A batch's lines, reused from batch to batch. */
    private final JsonBytes lines = new JsonBytes();

    private Path dir;
    private Path positionFile;
    private long maxFileSize;
    private boolean events;
    private FileChannel channel;
    private Path file;
    private long position = -1;
    private long epoch;

    @Override
    public void open(SinkContext context) throws IOException {
        this.context = context;
        this.attributes = context.attributes();
        this.dir = Path.of(context.required("dir"));
        this.maxFileSize = context.bytes("max.file.size", "256m");
        this.events = context.mode() == StorageMode.SESSIONS_AND_EVENTS;
        Files.createDirectories(dir);
        positionFile = dir.resolve(context.name() + ".position");
        if (Files.exists(positionFile)) {
            String[] f = Files.readString(positionFile, StandardCharsets.US_ASCII)
                    .trim()
                    .split(" ");
            position = Long.parseLong(f[0]);
            epoch = Long.parseLong(f[1]);
            file = dir.resolve(f[2]);
            long length = Long.parseLong(f[3]);
            channel = FileChannel.open(file, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
            if (channel.size() > length) {
                channel.truncate(length); // the tail of a batch that was never confirmed
                channel.force(true);
            }
            channel.position(length);
        }
    }

    @Override
    public CheckpointStyle checkpointStyle() {
        return CheckpointStyle.TRANSACTIONAL;
    }

    @Override
    public long storedPosition() {
        return position;
    }

    @Override
    public void write(Batch batch) throws IOException, FencedException {
        if (batch.epoch() < epoch) {
            throw new FencedException("epoch " + batch.epoch() + " < stored epoch " + epoch);
        }
        if (channel == null || channel.size() >= maxFileSize) {
            rotate(batch.fromPosition());
        }
        JsonBytes out = lines.reset(); // the batch's lines as UTF-8, no string on the way (ADR 0071 X4)
        if (events) {
            for (ExportEvent e : batch.events()) {
                ExportJson.event(out, e, attributes);
                out.newline();
            }
        }
        for (SessionSnapshot s : batch.sessions()) {
            ExportJson.session(out, s, attributes);
            out.newline();
        }
        for (io.radiusward.export.TacacsRecord r :
                batch.tacacs()) { // in every mode: the TACACS+ audit trail (ADR 0070)
            ExportJson.tacacs(out, r);
            out.newline();
        }
        ByteBuffer bytes = ByteBuffer.wrap(out.bytes(), 0, out.length());
        while (bytes.hasRemaining()) {
            channel.write(bytes);
        }
        channel.force(true);
        String record = batch.toPosition() + " " + batch.epoch() + " " + file.getFileName() + " " + channel.position();
        Path tmp = dir.resolve(context.name() + ".position.tmp");
        try (FileChannel c = FileChannel.open(
                tmp, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
            c.write(ByteBuffer.wrap(record.getBytes(StandardCharsets.US_ASCII)));
            c.force(true);
        }
        try {
            Files.move(tmp, positionFile, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(tmp, positionFile, StandardCopyOption.REPLACE_EXISTING);
        }
        position = batch.toPosition();
        epoch = batch.epoch();
    }

    private void rotate(long fromPosition) throws IOException {
        if (channel != null) {
            channel.close();
        }
        file = dir.resolve(context.name() + "-m" + context.memberId() + "-" + fromPosition + ".jsonl");
        channel = FileChannel.open(file, StandardOpenOption.CREATE, StandardOpenOption.WRITE);
        channel.position(channel.size());
    }

    @Override
    public void close() {
        if (channel != null) {
            try {
                channel.close();
            } catch (IOException ignored) {
                // closing after a failed write; reopening truncates to the recorded length
            }
            channel = null;
        }
    }
}

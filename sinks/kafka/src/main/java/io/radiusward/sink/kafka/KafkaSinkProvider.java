/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.sink.kafka;

import io.radiusward.export.AccountingSink;
import io.radiusward.export.ExportedSessions;
import io.radiusward.export.SinkContext;
import io.radiusward.export.SinkProvider;

/** {@code sink.<name>.type = kafka}. */
public final class KafkaSinkProvider implements SinkProvider {

    @Override
    public String type() {
        return "kafka";
    }

    @Override
    public AccountingSink create() {
        return new KafkaSink();
    }

    /** The sessions topic, newest version per session: for {@code radiusward admin verify-export}. */
    @Override
    public ExportedSessions exportedSessions(SinkContext context) {
        return new KafkaExportedSessions(context);
    }
}

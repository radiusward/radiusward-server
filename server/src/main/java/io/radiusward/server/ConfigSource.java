/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import java.sql.SQLException;
import java.util.List;

/** Where the configuration database's rows come from (ADR 0074, V6a): the database, or a test's list. */
interface ConfigSource extends AutoCloseable {
    /** Every row in name order; throws when the database cannot be read. */
    List<ConfigRow> read() throws SQLException;

    @Override
    default void close() {}
}

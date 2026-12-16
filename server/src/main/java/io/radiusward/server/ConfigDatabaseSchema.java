/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.export.SqlMigrations;

/** The configuration database's full SQL, for a DBA ({@code admin export-schema --type config}, ADR 0074 V6a). */
public final class ConfigDatabaseSchema {

    private ConfigDatabaseSchema() {}

    /** Every migration with its {@code schema_version} row, in the schema {@code radiusward_config}. */
    public static String script() {
        return "CREATE SCHEMA IF NOT EXISTS " + ConfigDatabase.SCHEMA + ";\nSET search_path TO " + ConfigDatabase.SCHEMA
                + ";\n\n" + SqlMigrations.script(ConfigDatabase.Jdbc.migrations());
    }
}

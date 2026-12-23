/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.export;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

class SqlMigrationsTest {

    @Test
    void aMigrationIsSplitAtTheSemicolonsThatEndAStatement() {
        assertThat(SqlMigrations.statements("""
                        -- a comment before the first statement
                        CREATE TABLE a (x int);
                        CREATE INDEX a_x
                            ON a (x);
                        """))
                .containsExactly("CREATE TABLE a (x int)", "CREATE INDEX a_x\n    ON a (x)");
    }

    /** A function's body (PL/pgSQL, between $$) has its own semicolons: they end no statement of the migration. */
    @Test
    void aFunctionsBodyIsOneStatement() {
        List<String> statements = SqlMigrations.statements("""
                CREATE FUNCTION f() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN
                    INSERT INTO b SELECT 1;
                    RETURN NULL;
                END
                $$;
                CREATE TRIGGER t AFTER INSERT ON a FOR EACH STATEMENT EXECUTE FUNCTION f();
                """);
        assertThat(statements).hasSize(2);
        assertThat(statements.get(0))
                .startsWith("CREATE FUNCTION f()")
                .contains("INSERT INTO b SELECT 1;\n    RETURN NULL;")
                .endsWith("$$");
        assertThat(statements.get(1)).startsWith("CREATE TRIGGER t");
    }
}

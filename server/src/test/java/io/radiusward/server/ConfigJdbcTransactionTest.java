/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** What a configuration write reports when the connection fails around its commit. */
class ConfigJdbcTransactionTest {

    private final List<String> calls = new ArrayList<>();
    private int dropped;

    /** A connection that records its calls and fails the one named {@code failing} ("" for none). */
    private Connection connection(String failing) {
        return (Connection) Proxy.newProxyInstance(
                getClass().getClassLoader(), new Class<?>[] {Connection.class}, (proxy, method, args) -> {
                    String call = method.getName() + (args == null ? "" : "(" + args[0] + ")");
                    calls.add(call);
                    if (call.equals(failing)) {
                        throw new SQLException("connection lost at " + call);
                    }
                    return null;
                });
    }

    @Test
    void aWriteIsCommittedAndTheConnectionGoesBackToAutoCommit() throws Exception {
        Long result = ConfigJdbc.<Long>transaction(connection(""), c -> 7L, () -> dropped++);
        assertThat(result).isEqualTo(7L);
        assertThat(calls).containsExactly("setAutoCommit(false)", "commit", "setAutoCommit(true)");
        assertThat(dropped).isZero();
    }

    /** The commit went through: the write happened, whatever the connection does next. */
    @Test
    void aConnectionLostRightAfterTheCommitStillReportsTheWrite() throws Exception {
        Long result = ConfigJdbc.<Long>transaction(connection("setAutoCommit(true)"), c -> 7L, () -> dropped++);
        assertThat(result)
                .as("not an error: a retry would find its own write and report a conflict")
                .isEqualTo(7L);
        assertThat(dropped).as("connected again next time").isEqualTo(1);
    }

    @Test
    void aFaultBeforeOrInTheCommitRollsBackDropsTheConnectionAndIsThrown() {
        assertThatThrownBy(() -> ConfigJdbc.transaction(connection("commit"), c -> 7L, () -> dropped++))
                .isInstanceOf(SQLException.class)
                .hasMessageContaining("commit");
        assertThat(calls).containsExactly("setAutoCommit(false)", "commit", "rollback");
        assertThat(dropped).isEqualTo(1);

        calls.clear();
        assertThatThrownBy(() -> ConfigJdbc.transaction(
                        connection(""),
                        c -> {
                            throw new IllegalStateException("the work failed");
                        },
                        () -> dropped++))
                .isInstanceOf(IllegalStateException.class);
        assertThat(calls).containsExactly("setAutoCommit(false)", "rollback");
        assertThat(dropped).isEqualTo(2);

        calls.clear();
        assertThatThrownBy(() -> ConfigJdbc.transaction(connection("setAutoCommit(false)"), c -> 7L, () -> dropped++))
                .isInstanceOf(SQLException.class);
        assertThat(dropped).isEqualTo(3);
    }
}

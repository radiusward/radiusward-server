/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.testing;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import org.testcontainers.postgresql.PostgreSQLContainer;

/**
 * A PostgreSQL for a test, the one every module's tests use: Docker checked ({@link DockerRequirement}), the image
 * the project tests against, started and accepting connections before {@link #start} returns. Close it when done.
 */
public final class Postgres implements AutoCloseable {

    /** The image the project tests against. */
    public static final String IMAGE = "postgres:17-alpine";

    private final PostgreSQLContainer container;

    private Postgres(PostgreSQLContainer container) {
        this.container = container;
    }

    /** A new PostgreSQL, ready; skips or fails the test as {@link DockerRequirement#check()} says without Docker. */
    public static Postgres start() {
        DockerRequirement.check();
        PostgreSQLContainer container = new PostgreSQLContainer(IMAGE);
        container.start();
        try {
            Await.database(container.getJdbcUrl(), container.getUsername(), container.getPassword());
        } catch (RuntimeException e) {
            container.stop();
            throw e;
        }
        return new Postgres(container);
    }

    public String url() {
        return container.getJdbcUrl();
    }

    public String user() {
        return container.getUsername();
    }

    public String password() {
        return container.getPassword();
    }

    /** A new connection as {@link #user}. */
    public Connection connect() throws SQLException {
        return DriverManager.getConnection(url(), user(), password());
    }

    @Override
    public void close() {
        container.stop();
    }
}

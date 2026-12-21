/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.server;

import io.radiusward.export.SqlMigrations;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;

/**
 * The rows of {@code radiusward_config.virtual_server} and {@code nas_client} over JDBC, the schema created or checked
 * first.
 */
final class ConfigJdbc implements ConfigStore {

    private static final String SELECT = "SELECT v.name, v.version, s.key, s.value #>> '{}', jsonb_typeof(s.value),"
            + " x.secret, x.previous, x.previous_until FROM virtual_server v"
            + " LEFT JOIN virtual_server_secret x ON x.name = v.name"
            + " LEFT JOIN LATERAL jsonb_each(v.settings) s ON true ORDER BY v.name, s.key";

    private static final String SELECT_NAS = "SELECT n.name, n.version, s.key, s.value #>> '{}', jsonb_typeof(s.value)"
            + " FROM nas_client n LEFT JOIN LATERAL jsonb_each(n.settings) s ON true ORDER BY n.name, s.key";

    private static final String SELECT_NAS_SECRETS =
            "SELECT name, key, secret FROM nas_client_secret ORDER BY name, key";

    private static final String SELECT_SETTING_SECRETS =
            "SELECT name, key, secret FROM virtual_server_setting_secret ORDER BY name, key";

    private final String url;
    private final String user;
    private final String password;
    private final SqlMigrations.Manage manage;
    private Connection connection;

    ConfigJdbc(String url, String user, String password, SqlMigrations.Manage manage) {
        this.url = url;
        this.user = user;
        this.password = password;
        this.manage = manage;
    }

    static List<SqlMigrations.Migration> migrations() {
        return SqlMigrations.load(ConfigDatabase.class.getClassLoader(), "io/radiusward/server/config/migrations");
    }

    private synchronized Connection connection() throws SQLException {
        if (connection != null && connection.isValid(2)) {
            return connection;
        }
        close();
        Properties props = new Properties();
        if (!user.isEmpty()) {
            props.setProperty("user", user);
        }
        if (!password.isEmpty()) {
            props.setProperty("password", password);
        }
        props.setProperty("ApplicationName", "radiusward-server-config");
        props.setProperty("currentSchema", ConfigDatabase.SCHEMA); // its own schema_version, apart from a sink's
        props.setProperty("connectTimeout", "5");
        props.setProperty("socketTimeout", "10");
        Connection c = DriverManager.getConnection(url, props);
        try {
            if (manage == SqlMigrations.Manage.AUTO) {
                try (Statement st = c.createStatement()) {
                    st.execute("CREATE SCHEMA IF NOT EXISTS radiusward_config");
                }
            }
            SqlMigrations.apply(
                    c, migrations(), manage, "SELECT pg_advisory_lock(7102)", "SELECT pg_advisory_unlock(7102)");
        } catch (SQLException | RuntimeException e) {
            c.close();
            throw e;
        }
        connection = c;
        return c;
    }

    private static String base64(byte[] b) {
        return b == null ? null : java.util.Base64.getEncoder().encodeToString(b);
    }

    @Override
    public synchronized List<ConfigRow> read() throws SQLException {
        try {
            Map<String, Map<String, String>> secrets = sealed(SELECT_SETTING_SECRETS); // V6e
            List<ConfigRow> rows = rows(SELECT, "virtual-server.", rs -> {
                java.sql.Timestamp until = rs.getTimestamp(8);
                return new ConfigRow(
                                rs.getString(1),
                                Map.of(),
                                rs.getLong(2),
                                null,
                                base64(rs.getBytes(6)),
                                base64(rs.getBytes(7)),
                                until == null ? null : until.toInstant())
                        .withSecrets(secrets.get(rs.getString(1)));
            });
            rows.addAll(nasRows());
            return rows;
        } catch (SQLException e) {
            close(); // connect again next time
            throw e;
        }
    }

    /** The NAS entries' rows (ADR 0075), with their sealed secrets; in the same connection as the virtual servers. */
    private List<ConfigRow> nasRows() throws SQLException {
        Map<String, Map<String, String>> secrets = sealed(SELECT_NAS_SECRETS);
        return rows(
                SELECT_NAS,
                "nas.",
                rs -> ConfigRow.nas(rs.getString(1), Map.of(), rs.getLong(2), null, secrets.get(rs.getString(1))));
    }

    /** Sealed secrets by row name and key, base64, from {@code select} (name, key, secret). */
    private Map<String, Map<String, String>> sealed(String select) throws SQLException {
        Map<String, Map<String, String>> secrets = new TreeMap<>();
        try (PreparedStatement st = connection().prepareStatement(select);
                ResultSet rs = st.executeQuery()) {
            while (rs.next()) {
                secrets.computeIfAbsent(rs.getString(1), k -> new TreeMap<>())
                        .put(rs.getString(2), base64(rs.getBytes(3)));
            }
        }
        return secrets;
    }

    /** What a row is made of before its settings: read from its first line of {@code SELECT}. */
    private interface RowStart {
        ConfigRow of(ResultSet first) throws SQLException;
    }

    /**
     * The rows of {@code select}, one line per setting (name, version, key, value, JSON type, then what {@code start}
     * reads), in name order: each row is {@code start}'s with the settings of its lines. A nested value makes the row's
     * problem, named {@code prefix + name + "." + key}.
     */
    private List<ConfigRow> rows(String select, String prefix, RowStart start) throws SQLException {
        try (PreparedStatement st = connection().prepareStatement(select);
                ResultSet rs = st.executeQuery()) {
            List<ConfigRow> rows = new ArrayList<>();
            ConfigRow at = null;
            Map<String, String> settings = new TreeMap<>();
            String problem = null;
            while (rs.next()) {
                if (at == null || !rs.getString(1).equals(at.name())) {
                    if (at != null) {
                        rows.add(withSettings(at, settings, problem));
                    }
                    at = start.of(rs);
                    settings = new TreeMap<>();
                    problem = null;
                }
                String key = rs.getString(3);
                if (key == null) {
                    continue; // no settings
                }
                String type = rs.getString(5);
                if (type.equals("object") || type.equals("array") || type.equals("null")) {
                    problem = prefix + at.name() + "." + key + ": a string, number or boolean expected, got " + type;
                } else {
                    settings.put(key, rs.getString(4));
                }
            }
            if (at != null) {
                rows.add(withSettings(at, settings, problem));
            }
            return rows;
        }
    }

    private static ConfigRow withSettings(ConfigRow r, Map<String, String> settings, String problem) {
        return new ConfigRow(
                r.name(),
                settings,
                r.version(),
                problem,
                r.secret(),
                r.previous(),
                r.previousUntil(),
                r.kind(),
                r.secrets());
    }

    /** Settings as the JSON object the column holds: every value a string, as the file has them. */
    static String json(Map<String, String> settings) {
        io.radiusward.common.management.JsonWriter json = new io.radiusward.common.management.JsonWriter();
        new TreeMap<>(settings).forEach(json::field);
        return json.finish();
    }

    /** Runs {@code work} in one transaction, connecting again next time if it fails. */
    private <T> T transaction(SqlWork<T> work) throws SQLException {
        return transaction(connection(), work, this::close);
    }

    /**
     * Runs {@code work} on {@code c} in one transaction. A fault before or in the commit rolls back, drops the
     * connection ({@code drop}) and is thrown. Once the commit has succeeded the result stands: a connection that
     * then fails to go back to auto-commit is dropped too, but the write happened and is reported as such (reporting
     * it as failed made the caller try again and find a version conflict with its own write).
     */
    static <T> T transaction(Connection c, SqlWork<T> work, Runnable drop) throws SQLException {
        T result;
        try {
            c.setAutoCommit(false);
            result = work.run(c);
            c.commit();
        } catch (SQLException | RuntimeException e) {
            try {
                c.rollback();
            } catch (SQLException ignored) {
                // the connection is dropped below
            }
            drop.run();
            throw e;
        }
        try {
            c.setAutoCommit(true);
        } catch (SQLException e) {
            drop.run(); // committed; the next call connects again
        }
        return result;
    }

    interface SqlWork<T> {
        T run(Connection c) throws SQLException;
    }

    private static void putSecret(Connection c, String name, byte[] sealed) throws SQLException {
        try (PreparedStatement st = c.prepareStatement("INSERT INTO virtual_server_secret (name, secret) VALUES"
                + " (?, ?) ON CONFLICT (name) DO UPDATE SET secret = EXCLUDED.secret, previous = NULL,"
                + " previous_until = NULL, changed_at = now()")) {
            st.setString(1, name);
            st.setBytes(2, sealed);
            st.executeUpdate();
        }
    }

    /** A virtual server's secret settings put and dropped (V6e), in the transaction of its settings. */
    private static void settingSecrets(Connection c, String name, Map<String, byte[]> put, java.util.Set<String> drop)
            throws SQLException {
        try (PreparedStatement st = c.prepareStatement("INSERT INTO virtual_server_setting_secret (name, key, secret)"
                + " VALUES (?, ?, ?) ON CONFLICT (name, key) DO UPDATE SET secret = EXCLUDED.secret,"
                + " changed_at = now()")) {
            for (Map.Entry<String, byte[]> e : new TreeMap<>(put).entrySet()) {
                st.setString(1, name);
                st.setString(2, e.getKey());
                st.setBytes(3, e.getValue());
                st.addBatch();
            }
            st.executeBatch();
        }
        try (PreparedStatement d =
                c.prepareStatement("DELETE FROM virtual_server_setting_secret WHERE name = ? AND key = ?")) {
            for (String key : new java.util.TreeSet<>(drop)) {
                d.setString(1, name);
                d.setString(2, key);
                d.addBatch();
            }
            d.executeBatch();
        }
    }

    @Override
    public synchronized long create(
            String name, Map<String, String> settings, String by, byte[] sealed, Map<String, byte[]> secrets)
            throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("INSERT INTO virtual_server (name, settings, changed_by)"
                    + " VALUES (?, ?::jsonb, ?) ON CONFLICT (name) DO NOTHING RETURNING version")) {
                st.setString(1, name);
                st.setString(2, json(settings));
                st.setString(3, by);
                try (ResultSet rs = st.executeQuery()) {
                    if (!rs.next()) {
                        return -1L;
                    }
                    long version = rs.getLong(1);
                    if (sealed != null) {
                        putSecret(c, name, sealed);
                    }
                    settingSecrets(c, name, secrets, java.util.Set.of());
                    return version;
                }
            }
        });
    }

    @Override
    public synchronized long replace(
            String name,
            Map<String, String> settings,
            long expected,
            String by,
            byte[] sealed,
            boolean dropSecret,
            Map<String, byte[]> put,
            java.util.Set<String> drop)
            throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("UPDATE virtual_server SET settings = ?::jsonb,"
                    + " version = nextval('virtual_server_version'), changed_at = now(), changed_by = ?"
                    + " WHERE name = ? AND version = ? RETURNING version")) {
                st.setString(1, json(settings));
                st.setString(2, by);
                st.setString(3, name);
                st.setLong(4, expected);
                try (ResultSet rs = st.executeQuery()) {
                    if (!rs.next()) {
                        return exists(c, Table.VIRTUAL_SERVER, name) ? -1L : -2L;
                    }
                    long version = rs.getLong(1);
                    if (sealed != null) {
                        putSecret(c, name, sealed);
                    } else if (dropSecret) {
                        try (PreparedStatement d =
                                c.prepareStatement("DELETE FROM virtual_server_secret WHERE name = ?")) {
                            d.setString(1, name);
                            d.executeUpdate();
                        }
                    }
                    settingSecrets(c, name, put, drop);
                    return version;
                }
            }
        });
    }

    @Override
    public synchronized long delete(String name, long expected) throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st =
                    c.prepareStatement("DELETE FROM virtual_server WHERE name = ? AND version = ?")) {
                st.setString(1, name);
                st.setLong(2, expected);
                if (st.executeUpdate() > 0) {
                    return 0L;
                }
            }
            return exists(c, Table.VIRTUAL_SERVER, name) ? -1L : -2L;
        });
    }

    @Override
    public synchronized Rotation rotate(String name, byte[] sealed, Instant until, Instant now) throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("UPDATE virtual_server_secret SET previous = secret,"
                    + " previous_until = ?, secret = ?, changed_at = now() WHERE name = ?"
                    + " AND (previous_until IS NULL OR previous_until <= ?)")) { // no overlap running: with the change
                st.setTimestamp(1, java.sql.Timestamp.from(until));
                st.setBytes(2, sealed);
                st.setString(3, name);
                st.setTimestamp(4, java.sql.Timestamp.from(now));
                if (st.executeUpdate() > 0) {
                    return Rotation.ROTATED;
                }
            }
            return exists(c, Table.VIRTUAL_SERVER_SECRET, name) ? Rotation.OVERLAP : Rotation.NO_SECRET;
        });
    }

    @Override
    public synchronized boolean endOverlap(String name) throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("UPDATE virtual_server_secret SET previous = NULL,"
                    + " previous_until = NULL, changed_at = now() WHERE name = ?")) {
                st.setString(1, name);
                return st.executeUpdate() > 0;
            }
        });
    }

    private static void putNasSecrets(Connection c, String name, Map<String, byte[]> sealed) throws SQLException {
        try (PreparedStatement st = c.prepareStatement("INSERT INTO nas_client_secret (name, key, secret) VALUES"
                + " (?, ?, ?) ON CONFLICT (name, key) DO UPDATE SET secret = EXCLUDED.secret, changed_at = now()")) {
            for (Map.Entry<String, byte[]> e : new TreeMap<>(sealed).entrySet()) {
                st.setString(1, name);
                st.setString(2, e.getKey());
                st.setBytes(3, e.getValue());
                st.addBatch();
            }
            st.executeBatch();
        }
    }

    @Override
    public synchronized long createNas(String name, Map<String, String> settings, String by, Map<String, byte[]> sealed)
            throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("INSERT INTO nas_client (name, settings, changed_by)"
                    + " VALUES (?, ?::jsonb, ?) ON CONFLICT (name) DO NOTHING RETURNING version")) {
                st.setString(1, name);
                st.setString(2, json(settings));
                st.setString(3, by);
                try (ResultSet rs = st.executeQuery()) {
                    if (!rs.next()) {
                        return -1L;
                    }
                    long version = rs.getLong(1);
                    putNasSecrets(c, name, sealed);
                    return version;
                }
            }
        });
    }

    @Override
    public synchronized long replaceNas(
            String name,
            Map<String, String> settings,
            long expected,
            String by,
            Map<String, byte[]> put,
            java.util.Set<String> drop)
            throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("UPDATE nas_client SET settings = ?::jsonb,"
                    + " version = nextval('nas_client_version'), changed_at = now(), changed_by = ?"
                    + " WHERE name = ? AND version = ? RETURNING version")) {
                st.setString(1, json(settings));
                st.setString(2, by);
                st.setString(3, name);
                st.setLong(4, expected);
                try (ResultSet rs = st.executeQuery()) {
                    if (!rs.next()) {
                        return exists(c, Table.NAS_CLIENT, name) ? -1L : -2L;
                    }
                    long version = rs.getLong(1);
                    putNasSecrets(c, name, put);
                    try (PreparedStatement d =
                            c.prepareStatement("DELETE FROM nas_client_secret WHERE name = ? AND key = ?")) {
                        for (String key : new java.util.TreeSet<>(drop)) {
                            d.setString(1, name);
                            d.setString(2, key);
                            d.addBatch();
                        }
                        d.executeBatch();
                    }
                    return version;
                }
            }
        });
    }

    /** A table of reports by server: its statements as constants, so no SQL is put together from text. */
    private enum Reports {
        TLS(
                "DELETE FROM server_tls_state WHERE server_id = ? OR updated_at < now() - interval '1 day'",
                "INSERT INTO server_tls_state (server_id, use, report) VALUES (?, ?, ?)",
                "SELECT server_id, use, report, updated_at, extract(epoch FROM now() - updated_at) FROM server_tls_state"
                        + " WHERE updated_at >= now() - interval '1 day' ORDER BY server_id, use"),
        PROXY(
                "DELETE FROM server_proxy_state WHERE server_id = ? OR updated_at < now() - interval '1 day'",
                "INSERT INTO server_proxy_state (server_id, proxy, report) VALUES (?, ?, ?)",
                "SELECT server_id, proxy, report, updated_at, extract(epoch FROM now() - updated_at) FROM"
                        + " server_proxy_state WHERE updated_at >= now() - interval '1 day' ORDER BY server_id, proxy"),
        LOADED(
                "DELETE FROM server_loaded_state WHERE server_id = ? OR updated_at < now() - interval '1 day'",
                "INSERT INTO server_loaded_state (server_id, what, report) VALUES (?, ?, ?)",
                "SELECT server_id, what, report, updated_at, extract(epoch FROM now() - updated_at) FROM"
                        + " server_loaded_state WHERE updated_at >= now() - interval '1 day' ORDER BY server_id, what");

        private final String delete;
        private final String insert;
        private final String select;

        Reports(String delete, String insert, String select) {
            this.delete = delete;
            this.insert = insert;
            this.select = select;
        }
    }

    @Override
    public synchronized void tls(int serverId, Map<String, String> reports) throws SQLException {
        write(Reports.TLS, serverId, reports);
    }

    @Override
    public synchronized List<TlsStateRow> tls() throws SQLException {
        return read(Reports.TLS);
    }

    @Override
    public synchronized void proxy(int serverId, Map<String, String> reports) throws SQLException {
        write(Reports.PROXY, serverId, reports);
    }

    @Override
    public synchronized List<TlsStateRow> proxy() throws SQLException {
        return read(Reports.PROXY);
    }

    @Override
    public synchronized void loaded(int serverId, Map<String, String> reports) throws SQLException {
        write(Reports.LOADED, serverId, reports);
    }

    @Override
    public synchronized List<TlsStateRow> loaded() throws SQLException {
        return read(Reports.LOADED);
    }

    private void write(Reports table, int serverId, Map<String, String> reports) throws SQLException {
        transaction(c -> {
            try (PreparedStatement d = c.prepareStatement(table.delete)) {
                d.setInt(1, serverId);
                d.executeUpdate();
            }
            try (PreparedStatement st = c.prepareStatement(table.insert)) {
                for (Map.Entry<String, String> r : new java.util.TreeMap<>(reports).entrySet()) {
                    st.setInt(1, serverId);
                    st.setString(2, r.getKey());
                    st.setString(3, r.getValue());
                    st.addBatch();
                }
                st.executeBatch();
            }
            return null;
        });
    }

    private List<TlsStateRow> read(Reports table) throws SQLException {
        return transaction(c -> {
            List<TlsStateRow> out = new java.util.ArrayList<>();
            try (PreparedStatement st = c.prepareStatement(table.select);
                    ResultSet rs = st.executeQuery()) {
                while (rs.next()) {
                    out.add(new TlsStateRow(
                            rs.getInt(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getTimestamp(4).toInstant(),
                            Duration.ofMillis((long) (rs.getDouble(5) * 1000))));
                }
            }
            return out;
        });
    }

    @Override
    public synchronized List<StoredCertificate> certificates() throws SQLException {
        return transaction(c -> {
            List<StoredCertificate> out = new java.util.ArrayList<>();
            try (PreparedStatement st = c.prepareStatement("SELECT name, kind, pem, key, version, changed_at,"
                            + " changed_by FROM certificate ORDER BY name");
                    ResultSet rs = st.executeQuery()) {
                while (rs.next()) {
                    out.add(new StoredCertificate(
                            rs.getString(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getBytes(4),
                            rs.getLong(5),
                            rs.getTimestamp(6).toInstant(),
                            rs.getString(7)));
                }
            }
            return out;
        });
    }

    @Override
    public synchronized long createCertificate(String name, String kind, String pem, byte[] key, String by)
            throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("INSERT INTO certificate (name, kind, pem, key, changed_by)"
                    + " VALUES (?, ?, ?, ?, ?) ON CONFLICT (name) DO NOTHING RETURNING version")) {
                st.setString(1, name);
                st.setString(2, kind);
                st.setString(3, pem);
                st.setBytes(4, key);
                st.setString(5, by);
                try (ResultSet rs = st.executeQuery()) {
                    return rs.next() ? rs.getLong(1) : -1L;
                }
            }
        });
    }

    @Override
    public synchronized long replaceCertificate(
            String name, String kind, String pem, byte[] key, long expected, String by) throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("UPDATE certificate SET pem = ?, key = ?,"
                    + " version = nextval('certificate_version'), changed_at = now(), changed_by = ?"
                    + " WHERE name = ? AND version = ? AND kind = ? RETURNING version")) {
                st.setString(1, pem);
                st.setBytes(2, key);
                st.setString(3, by);
                st.setString(4, name);
                st.setLong(5, expected);
                st.setString(6, kind);
                try (ResultSet rs = st.executeQuery()) {
                    if (rs.next()) {
                        return rs.getLong(1);
                    }
                }
            }
            return exists(c, Table.CERTIFICATE, name) ? -1L : -2L;
        });
    }

    @Override
    public synchronized long deleteCertificate(String name, long expected) throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("DELETE FROM certificate WHERE name = ? AND version = ?")) {
                st.setString(1, name);
                st.setLong(2, expected);
                if (st.executeUpdate() > 0) {
                    return 0L;
                }
            }
            return exists(c, Table.CERTIFICATE, name) ? -1L : -2L;
        });
    }

    /** The tables {@link #exists} looks in, each with its query as a constant: no SQL is put together from text. */
    private enum Table {
        VIRTUAL_SERVER("SELECT 1 FROM virtual_server WHERE name = ?"),
        VIRTUAL_SERVER_SECRET("SELECT 1 FROM virtual_server_secret WHERE name = ?"),
        NAS_CLIENT("SELECT 1 FROM nas_client WHERE name = ?"),
        CERTIFICATE("SELECT 1 FROM certificate WHERE name = ?");

        private final String query;

        Table(String query) {
            this.query = query;
        }
    }

    /** Whether {@code table} has row {@code name}. */
    private static boolean exists(Connection c, Table table, String name) throws SQLException {
        try (PreparedStatement exists = c.prepareStatement(table.query)) {
            exists.setString(1, name);
            try (ResultSet e = exists.executeQuery()) {
                return e.next();
            }
        }
    }

    @Override
    public synchronized long deleteNas(String name, long expected) throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("DELETE FROM nas_client WHERE name = ? AND version = ?")) {
                st.setString(1, name);
                st.setLong(2, expected);
                if (st.executeUpdate() > 0) {
                    return 0L; // its secrets go with it (ON DELETE CASCADE)
                }
            }
            return exists(c, Table.NAS_CLIENT, name) ? -1L : -2L;
        });
    }

    @Override
    public synchronized void ports(int serverId, List<PortStateRow> rows) throws SQLException {
        transaction(c -> {
            try (PreparedStatement d = c.prepareStatement("DELETE FROM server_port_state WHERE server_id = ?"
                    + " OR updated_at < now() - interval '1 day'")) {
                d.setInt(1, serverId);
                d.executeUpdate();
            }
            try (PreparedStatement st = c.prepareStatement("INSERT INTO server_port_state (server_id,"
                    + " virtual_server, transport, address, port, state, error, requests_per_minute, exposed)"
                    + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING")) {
                for (PortStateRow r : rows) {
                    st.setInt(1, serverId);
                    st.setString(2, r.virtualServer());
                    st.setString(3, r.transport());
                    st.setString(4, r.address());
                    st.setInt(5, r.port());
                    st.setString(6, r.state());
                    st.setString(7, r.error());
                    st.setObject(8, r.requestsPerMinute(), java.sql.Types.BIGINT);
                    st.setObject(9, r.exposed(), java.sql.Types.BOOLEAN);
                    st.addBatch();
                }
                st.executeBatch();
            }
            return null;
        });
    }

    @Override
    public synchronized void activity(
            int serverId, List<NasActivityRows.Activity> changed, List<NasActivityRows.Unknown> unknown)
            throws SQLException {
        transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("INSERT INTO nas_client_activity (server_id, name, access,"
                    + " accounting, accepted, rejected, last_seen, last_from) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
                    + " ON CONFLICT (server_id, name) DO UPDATE SET access = EXCLUDED.access,"
                    + " accounting = EXCLUDED.accounting, accepted = EXCLUDED.accepted, rejected = EXCLUDED.rejected,"
                    + " last_seen = EXCLUDED.last_seen, last_from = EXCLUDED.last_from, updated_at = now()")) {
                for (NasActivityRows.Activity r : changed) {
                    st.setInt(1, serverId);
                    st.setString(2, r.name());
                    st.setLong(3, r.access());
                    st.setLong(4, r.accounting());
                    st.setLong(5, r.accepted());
                    st.setLong(6, r.rejected());
                    st.setTimestamp(7, r.lastSeen() == null ? null : java.sql.Timestamp.from(r.lastSeen()));
                    st.setString(8, r.lastFrom());
                    st.addBatch();
                }
                st.executeBatch();
            }
            try (PreparedStatement st = c.prepareStatement("INSERT INTO nas_unknown_sender (server_id, address,"
                    + " virtual_server, kind, requests, last_seen, nas_identifier) VALUES (?, ?, ?, ?, ?, ?, ?)"
                    + " ON CONFLICT (server_id, address, virtual_server) DO UPDATE SET kind = EXCLUDED.kind,"
                    + " requests = EXCLUDED.requests, last_seen = EXCLUDED.last_seen,"
                    + " nas_identifier = EXCLUDED.nas_identifier")) {
                for (NasActivityRows.Unknown u : unknown) {
                    st.setInt(1, serverId);
                    st.setString(2, u.address());
                    st.setString(3, u.virtualServer());
                    st.setString(4, u.kind());
                    st.setLong(5, u.requests());
                    st.setTimestamp(6, java.sql.Timestamp.from(u.lastSeen()));
                    st.setString(7, u.nasIdentifier());
                    st.addBatch();
                }
                st.executeBatch();
            }
            try (PreparedStatement d =
                    c.prepareStatement("DELETE FROM nas_unknown_sender WHERE last_seen < now() - interval '1 day'")) {
                d.executeUpdate();
            }
            return null;
        });
    }

    @Override
    public synchronized void devices(int serverId, List<NasDevices.Row> changed) throws SQLException {
        transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("INSERT INTO nas_device_activity (server_id, nas, mac,"
                    + " first_seen, last_seen, last_from, access, accounting, accepted, rejected, refused, secret)"
                    + " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (server_id, nas, mac) DO UPDATE SET"
                    + " first_seen = EXCLUDED.first_seen, last_seen = EXCLUDED.last_seen,"
                    + " last_from = EXCLUDED.last_from, access = EXCLUDED.access, accounting = EXCLUDED.accounting,"
                    + " accepted = EXCLUDED.accepted, rejected = EXCLUDED.rejected, refused = EXCLUDED.refused,"
                    + " secret = EXCLUDED.secret")) {
                for (NasDevices.Row r : changed) {
                    st.setInt(1, serverId);
                    st.setString(2, r.nas());
                    st.setString(3, r.mac());
                    st.setTimestamp(4, java.sql.Timestamp.from(r.firstSeen()));
                    st.setTimestamp(5, java.sql.Timestamp.from(r.lastSeen()));
                    st.setString(6, r.lastFrom());
                    st.setLong(7, r.access());
                    st.setLong(8, r.accounting());
                    st.setLong(9, r.accepted());
                    st.setLong(10, r.rejected());
                    st.setLong(11, r.refused());
                    st.setString(12, r.secret());
                    st.addBatch();
                }
                st.executeBatch();
            }
            try (PreparedStatement d = c.prepareStatement(
                    "DELETE FROM nas_device_activity WHERE last_seen < now() - interval '30 days'")) {
                d.executeUpdate();
            }
            return null;
        });
    }

    @Override
    public synchronized java.util.Set<String> drainedHomes() throws SQLException {
        try (PreparedStatement st = connection().prepareStatement("SELECT home FROM home_server_drain");
                ResultSet rs = st.executeQuery()) {
            java.util.Set<String> out = new java.util.TreeSet<>();
            while (rs.next()) {
                out.add(rs.getString(1));
            }
            return out;
        }
    }

    @Override
    public synchronized boolean drain(String home, String by) throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st = c.prepareStatement(
                    "INSERT INTO home_server_drain (home, drained_by) VALUES (?, ?) ON CONFLICT DO NOTHING")) {
                st.setString(1, home);
                st.setString(2, by);
                return st.executeUpdate() > 0;
            }
        });
    }

    @Override
    public synchronized boolean resume(String home) throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("DELETE FROM home_server_drain WHERE home = ?")) {
                st.setString(1, home);
                return st.executeUpdate() > 0;
            }
        });
    }

    @Override
    public synchronized List<NasDevices.Registration> registrations() throws SQLException {
        try (PreparedStatement st = connection()
                .prepareStatement("SELECT nas, mac, name, state, changed_at, changed_by FROM nas_device"
                        + " ORDER BY nas, mac")) {
            try (ResultSet rs = st.executeQuery()) {
                List<NasDevices.Registration> out = new ArrayList<>();
                while (rs.next()) {
                    out.add(new NasDevices.Registration(
                            rs.getString(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getString(4),
                            rs.getTimestamp(5).toInstant(),
                            rs.getString(6)));
                }
                return out;
            }
        }
    }

    @Override
    public synchronized void register(List<NasDevices.Registration> rows) throws SQLException {
        transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("INSERT INTO nas_device (nas, mac, name, state, changed_at,"
                    + " changed_by) VALUES (?, ?, ?, ?, now(), ?) ON CONFLICT (nas, mac) DO UPDATE SET"
                    + " name = EXCLUDED.name, state = EXCLUDED.state, changed_at = now(),"
                    + " changed_by = EXCLUDED.changed_by")) {
                for (NasDevices.Registration r : rows) {
                    st.setString(1, r.nas());
                    st.setString(2, r.mac());
                    st.setString(3, r.name());
                    st.setString(4, r.state());
                    st.setString(5, r.changedBy());
                    st.addBatch();
                }
                st.executeBatch();
            }
            return null;
        });
    }

    @Override
    public synchronized boolean unregister(String nas, String mac) throws SQLException {
        return transaction(c -> {
            try (PreparedStatement st = c.prepareStatement("DELETE FROM nas_device WHERE nas = ? AND mac = ?")) {
                st.setString(1, nas);
                st.setString(2, mac);
                return st.executeUpdate() > 0;
            }
        });
    }

    @Override
    public synchronized List<NasDevices.Row> deviceRows(int serverId, String nas) throws SQLException {
        try (PreparedStatement st = connection()
                .prepareStatement("SELECT server_id, nas, mac, first_seen, last_seen, last_from, access, accounting,"
                        + " accepted, rejected, refused, secret FROM nas_device_activity WHERE (? < 0 OR server_id = ?)"
                        + " AND (? IS NULL OR nas = ?) ORDER BY server_id, nas, mac")) {
            st.setInt(1, serverId);
            st.setInt(2, serverId);
            st.setString(3, nas);
            st.setString(4, nas);
            try (ResultSet rs = st.executeQuery()) {
                List<NasDevices.Row> out = new ArrayList<>();
                while (rs.next()) {
                    out.add(new NasDevices.Row(
                            rs.getInt(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getTimestamp(4).toInstant(),
                            rs.getTimestamp(5).toInstant(),
                            rs.getString(6),
                            rs.getLong(7),
                            rs.getLong(8),
                            rs.getLong(9),
                            rs.getLong(10),
                            rs.getLong(11),
                            rs.getString(12)));
                }
                return out;
            }
        }
    }

    @Override
    public synchronized List<NasActivityRows.Activity> activity(int serverId) throws SQLException {
        try (PreparedStatement st = connection()
                .prepareStatement("SELECT server_id, name, access, accounting, accepted,"
                        + " rejected, last_seen, last_from FROM nas_client_activity WHERE ? < 0 OR server_id = ?"
                        + " ORDER BY server_id, name")) {
            st.setInt(1, serverId);
            st.setInt(2, serverId);
            try (ResultSet rs = st.executeQuery()) {
                List<NasActivityRows.Activity> out = new ArrayList<>();
                while (rs.next()) {
                    java.sql.Timestamp seen = rs.getTimestamp(7);
                    out.add(new NasActivityRows.Activity(
                            rs.getInt(1),
                            rs.getString(2),
                            rs.getLong(3),
                            rs.getLong(4),
                            rs.getLong(5),
                            rs.getLong(6),
                            seen == null ? null : seen.toInstant(),
                            rs.getString(8)));
                }
                return out;
            }
        }
    }

    @Override
    public synchronized List<NasActivityRows.Unknown> unknownSenders(int serverId) throws SQLException {
        try (PreparedStatement st = connection()
                .prepareStatement("SELECT server_id, address, virtual_server, kind,"
                        + " requests, last_seen, nas_identifier FROM nas_unknown_sender WHERE (? < 0 OR server_id = ?)"
                        + " AND last_seen >= now() - interval '1 day' ORDER BY last_seen DESC")) {
            st.setInt(1, serverId);
            st.setInt(2, serverId);
            try (ResultSet rs = st.executeQuery()) {
                List<NasActivityRows.Unknown> out = new ArrayList<>();
                while (rs.next()) {
                    out.add(new NasActivityRows.Unknown(
                            rs.getInt(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getString(4),
                            rs.getLong(5),
                            rs.getTimestamp(6).toInstant(),
                            rs.getString(7)));
                }
                return out;
            }
        }
    }

    @Override
    public synchronized List<PortStateRow> ports(String virtualServer, Duration stale) throws SQLException {
        try (PreparedStatement st = connection()
                .prepareStatement("SELECT server_id, virtual_server, transport, address, port, state, error,"
                        + " requests_per_minute, exposed, updated_at,"
                        + " updated_at < now() - make_interval(secs => ?) FROM server_port_state"
                        + " WHERE virtual_server = ? ORDER BY server_id, transport, address, port")) {
            st.setDouble(1, stale.toMillis() / 1000.0);
            st.setString(2, virtualServer);
            try (ResultSet rs = st.executeQuery()) {
                List<PortStateRow> out = new ArrayList<>();
                while (rs.next()) {
                    out.add(new PortStateRow(
                            rs.getInt(1),
                            rs.getString(2),
                            rs.getString(3),
                            rs.getString(4),
                            rs.getInt(5),
                            rs.getString(6),
                            rs.getString(7),
                            rs.getObject(8) == null ? null : rs.getLong(8),
                            rs.getObject(9) == null ? null : rs.getBoolean(9),
                            rs.getTimestamp(10).toInstant(),
                            rs.getBoolean(11)));
                }
                return out;
            }
        } catch (SQLException e) {
            close();
            throw e;
        }
    }

    @Override
    public synchronized void close() {
        if (connection != null) {
            try {
                connection.close();
            } catch (SQLException e) {
                // closing anyway
            }
            connection = null;
        }
    }
}

/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.store.sql;

import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.EditableStore;
import io.radiusward.auth.StoreContext;
import io.radiusward.auth.StoreUnavailableException;
import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * The SQL store with {@code writable = true} (ADR 0083): its users listed and changed through the users API, in the
 * FreeRADIUS tables plus radiusward's own {@code radiusward_user} (full name, when the password was set, created,
 * changed, version), created when missing. PostgreSQL. One user's rows change in one transaction, after its version is
 * checked under a row lock.
 */
final class WritableSqlStore extends SqlStore implements EditableStore {

    private final String check;
    private final String reply;
    private final String userGroup;
    private final String groupCheck;
    private final String groupReply;
    private final String info;
    private final String groupInfo;
    private final String macFormat;
    private final Sql sql;
    private volatile boolean ready;

    /** The forms a device's name may take ({@code mac.format}). */
    static final List<String> MAC_FORMATS = List.of(
            "aabbccddeeff",
            "AABBCCDDEEFF",
            "aa:bb:cc:dd:ee:ff",
            "AA:BB:CC:DD:EE:FF",
            "aa-bb-cc-dd-ee-ff",
            "AA-BB-CC-DD-EE-FF",
            "aabb.ccdd.eeff");

    /** A name that is a MAC address in one of those forms: a device. */
    static final String MAC_NAME =
            "^([0-9a-fA-F]{12}|([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}|[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4}\\.[0-9a-fA-F]{4})$";

    WritableSqlStore(StoreContext context) {
        super(context);
        this.check = table(context, "radcheck");
        this.reply = table(context, "radreply");
        this.userGroup = table(context, "radusergroup");
        this.groupCheck = table(context, "radgroupcheck");
        this.groupReply = table(context, "radgroupreply");
        this.info = table(context, "radiusward_user");
        this.groupInfo = table(context, "radiusward_group");
        this.macFormat = context.setting("mac.format", "aabbccddeeff");
        if (!MAC_FORMATS.contains(macFormat)) {
            throw new IllegalArgumentException(
                    "auth.store." + name + ".mac.format: one of " + String.join(", ", MAC_FORMATS));
        }
        this.sql = new Sql();
    }

    /**
     * Every statement, built once from the table names {@link SqlStore#table} has checked, as {@link SqlStore} does:
     * nothing a request carries is ever part of the SQL.
     */
    private final class Sql {
        final String createInfo = "CREATE TABLE IF NOT EXISTS " + info
                + " (username text PRIMARY KEY, full_name text NOT NULL DEFAULT '', password_set_at timestamptz,"
                + " created_at timestamptz NOT NULL DEFAULT now(), changed_at timestamptz NOT NULL DEFAULT now(),"
                + " version bigint NOT NULL DEFAULT 0)";
        final String createGroupInfo = "CREATE TABLE IF NOT EXISTS " + groupInfo
                + " (groupname text PRIMARY KEY, created_at timestamptz NOT NULL DEFAULT now(),"
                + " changed_at timestamptz NOT NULL DEFAULT now(), version bigint NOT NULL DEFAULT 0)";

        /**
         * Users and groups take their versions from one sequence, as virtual servers do: a user deleted and created
         * again never gets a version a client may still hold.
         */
        private final String versions = info + "_version";

        final String createVersions = "CREATE SEQUENCE IF NOT EXISTS " + versions;
        /** The sequence past every version already written, for tables that were there before it. */
        final String catchUpVersions = "SELECT setval('" + versions + "', greatest((SELECT last_value FROM " + versions
                + "), (SELECT coalesce(max(version), 0) FROM " + info + "), (SELECT coalesce(max(version), 0) FROM "
                + groupInfo + "), 1))";

        private final String nextVersion = "nextval('" + versions + "')";

        private final String names = "SELECT username FROM " + check + " UNION SELECT username FROM " + reply
                + " UNION SELECT username FROM " + userGroup + " UNION SELECT username FROM " + info;
        private final String groupNames = "SELECT groupname FROM " + userGroup + " UNION SELECT groupname FROM "
                + groupCheck + " UNION SELECT groupname FROM " + groupReply + " UNION SELECT groupname FROM "
                + groupInfo;

        /** Per {@link Kind}, by its ordinal: the count, and one page after a name. */
        final List<String> count = new ArrayList<>();

        final List<String> page = new ArrayList<>();

        {
            for (Kind kind : Kind.values()) {
                String where = " WHERE (? = '' OR n.username ILIKE ? OR i.full_name ILIKE ?)"
                        + " AND (? = '' OR EXISTS (SELECT 1 FROM " + userGroup + " m WHERE m.username = n.username"
                        + " AND m.groupname = ?))"
                        + switch (kind) {
                            case PEOPLE -> " AND n.username !~ '" + MAC_NAME + "'";
                            case DEVICES -> " AND n.username ~ '" + MAC_NAME + "'";
                            case ALL -> "";
                        };
                String from = " FROM (" + names + ") n LEFT JOIN " + info + " i ON i.username = n.username";
                count.add("SELECT count(*)" + from + where);
                page.add("SELECT n.username" + from + where
                        + " AND (?::text IS NULL OR n.username > ?) ORDER BY n.username LIMIT ?");
            }
        }

        final String groups = "SELECT groupname FROM (" + groupNames + ") g ORDER BY 1";
        final String checks = "SELECT username, attribute, op, value FROM " + check
                + " WHERE username = ANY(?) ORDER BY username, id";
        final String replies = "SELECT username, attribute, op, value FROM " + reply
                + " WHERE username = ANY(?) ORDER BY username, id";
        final String memberships = "SELECT username, groupname FROM " + userGroup
                + " WHERE username = ANY(?) ORDER BY username, priority, groupname";
        final String infos = "SELECT username, full_name, password_set_at, created_at, changed_at, version FROM " + info
                + " WHERE username = ANY(?)";
        /** No row when another create of the name came first: it waits for that one's commit, then finds it. */
        final String insertInfo = "INSERT INTO " + info + " (username, full_name, password_set_at, version)"
                + " VALUES (?, ?, ?, " + nextVersion + ") ON CONFLICT (username) DO NOTHING RETURNING version";

        final String updateInfo = "UPDATE " + info + " SET full_name = ?, version = " + nextVersion
                + ", changed_at = now() WHERE username = ? RETURNING version";
        final String updateInfoAndPassword = "UPDATE " + info + " SET full_name = ?, version = " + nextVersion
                + ", changed_at = now(), password_set_at = ? WHERE username = ? RETURNING version";
        final List<String> deleteUser = List.of(
                "DELETE FROM " + check + " WHERE username = ?",
                "DELETE FROM " + reply + " WHERE username = ?",
                "DELETE FROM " + userGroup + " WHERE username = ?",
                "DELETE FROM " + info + " WHERE username = ?");
        final String deleteChecks = deleteUser.get(0);
        final String deleteChecksButPasswords =
                "DELETE FROM " + check + " WHERE username = ? AND attribute NOT ILIKE '%-Password'";
        final String deleteReplies = deleteUser.get(1);
        final String deleteMemberships = deleteUser.get(2);
        final String claimInfo =
                "INSERT INTO " + info + " (username, version) VALUES (?, 0)" + " ON CONFLICT (username) DO NOTHING";
        final String lockInfo = "SELECT version FROM " + info + " WHERE username = ? FOR UPDATE";
        final String exists = "SELECT 1 FROM (" + names + ") n WHERE username = ? LIMIT 1";
        final String insertCheck = "INSERT INTO " + check + " (username, attribute, op, value) VALUES (?, ?, ?, ?)";
        final String insertReply = "INSERT INTO " + reply + " (username, attribute, op, value) VALUES (?, ?, ?, ?)";
        final String insertMembership =
                "INSERT INTO " + userGroup + " (username, groupname, priority) VALUES (?, ?, ?)";

        /** Of every group, and of one ({@code groupname = ?}). */
        final String groupChecks = groupItems(groupCheck, "");

        final String groupChecksOf = groupItems(groupCheck, " WHERE groupname = ?");
        final String groupReplies = groupItems(groupReply, "");
        final String groupRepliesOf = groupItems(groupReply, " WHERE groupname = ?");
        final String members = "SELECT groupname, count(DISTINCT username) FROM " + userGroup + " GROUP BY groupname";
        final String membersOf = "SELECT groupname, count(DISTINCT username) FROM " + userGroup
                + " WHERE groupname = ? GROUP BY groupname";
        final String groupInfos = "SELECT groupname, changed_at, version FROM " + groupInfo;
        final String groupInfosOf = "SELECT groupname, changed_at, version FROM " + groupInfo + " WHERE groupname = ?";

        final String insertGroupInfo = "INSERT INTO " + groupInfo + " (groupname, version) VALUES (?, " + nextVersion
                + ") ON CONFLICT (groupname) DO NOTHING RETURNING version";
        final String updateGroupInfo = "UPDATE " + groupInfo + " SET version = " + nextVersion
                + ", changed_at = now() WHERE groupname = ? RETURNING version";
        /** A group's members get new versions when it goes: a change read before would bring the group back. */
        final String touchMembers = "INSERT INTO " + info + " (username, version) SELECT username, " + nextVersion
                + " FROM (SELECT DISTINCT username FROM " + userGroup + " WHERE groupname = ?) m"
                + " ON CONFLICT (username) DO UPDATE SET version = EXCLUDED.version, changed_at = now()";

        final List<String> deleteGroup = List.of(
                "DELETE FROM " + groupCheck + " WHERE groupname = ?",
                "DELETE FROM " + groupReply + " WHERE groupname = ?",
                "DELETE FROM " + userGroup + " WHERE groupname = ?",
                "DELETE FROM " + groupInfo + " WHERE groupname = ?");
        final List<String> deleteGroupItems = deleteGroup.subList(0, 2);
        final String groupExists = "SELECT 1 FROM (" + groupNames + ") g WHERE groupname = ? LIMIT 1";
        final String claimGroupInfo = "INSERT INTO " + groupInfo + " (groupname, version) VALUES (?, 0)"
                + " ON CONFLICT (groupname) DO NOTHING";
        final String lockGroupInfo = "SELECT version FROM " + groupInfo + " WHERE groupname = ? FOR UPDATE";
        final String insertGroupCheck =
                "INSERT INTO " + groupCheck + " (groupname, attribute, op, value) VALUES (?, ?, ?, ?)";
        final String insertGroupReply =
                "INSERT INTO " + groupReply + " (groupname, attribute, op, value) VALUES (?, ?, ?, ?)";

        private static String groupItems(String table, String where) {
            return "SELECT groupname, attribute, op, value FROM " + table + where + " ORDER BY groupname, id";
        }
    }

    /** What one call does with its connection. */
    @FunctionalInterface
    private interface Work<T> {
        T on(Connection c) throws SQLException;
    }

    /** {@code work} on a pooled connection; {@code write}: in one transaction. */
    private <T> T with(boolean write, Work<T> work) throws StoreUnavailableException {
        Connection c;
        try {
            c = pool.borrow();
        } catch (SQLException e) {
            throw new StoreUnavailableException("store " + name + ": " + e.getMessage(), e);
        }
        boolean broken = true;
        try {
            ensure(c);
            T out;
            if (write) {
                c.setAutoCommit(false);
                try {
                    out = work.on(c);
                    c.commit();
                } catch (SQLException | RuntimeException e) {
                    c.rollback();
                    throw e;
                } finally {
                    c.setAutoCommit(true);
                }
            } else {
                out = work.on(c);
            }
            broken = false;
            return out;
        } catch (Refused e) {
            broken = false; // a 404, 409 or 412: rolled back, the connection is as good as before
            throw e;
        } catch (SQLException e) {
            throw new StoreUnavailableException("store " + name + ": " + e.getMessage(), e);
        } finally {
            pool.release(c, broken);
        }
    }

    /** {@code radiusward_user}, once: what the FreeRADIUS tables have no place for. */
    private void ensure(Connection c) throws SQLException {
        if (ready) {
            return;
        }
        synchronized (this) {
            if (ready) {
                return;
            }
            for (String statement : List.of(sql.createInfo, sql.createGroupInfo, sql.createVersions)) {
                try (PreparedStatement st = c.prepareStatement(statement)) {
                    st.setQueryTimeout(queryTimeoutSeconds);
                    st.execute();
                }
            }
            try (PreparedStatement st = c.prepareStatement(sql.catchUpVersions)) {
                st.setQueryTimeout(queryTimeoutSeconds);
                st.executeQuery().close();
            }
            ready = true;
        }
    }

    @Override
    public String macFormat() {
        return macFormat;
    }

    @Override
    public Page list(String query, String group, Kind kind, int limit, String after) throws StoreUnavailableException {
        String q = query == null ? "" : query.strip();
        String g = group == null ? "" : group.strip();
        String like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
        int k = (kind == null ? Kind.ALL : kind).ordinal();
        int size = Math.max(1, limit);
        return with(false, c -> {
            long total;
            try (PreparedStatement st = c.prepareStatement(sql.count.get(k))) {
                st.setQueryTimeout(queryTimeoutSeconds);
                bindFilter(st, q, like, g);
                try (ResultSet r = st.executeQuery()) {
                    r.next();
                    total = r.getLong(1);
                }
            }
            List<String> page = new ArrayList<>();
            try (PreparedStatement st = c.prepareStatement(sql.page.get(k))) {
                st.setQueryTimeout(queryTimeoutSeconds);
                int i = bindFilter(st, q, like, g);
                st.setString(i++, after);
                st.setString(i++, after);
                st.setInt(i, size + 1);
                try (ResultSet r = st.executeQuery()) {
                    while (r.next()) {
                        page.add(r.getString(1));
                    }
                }
            }
            String next = page.size() > size ? page.get(size - 1) : null;
            List<String> shown = page.subList(0, Math.min(size, page.size()));
            Map<String, StoredUser> users = load(c, shown);
            // one deleted between the page and its rows is left out
            return new Page(
                    shown.stream().map(users::get).filter(Objects::nonNull).toList(), total, next);
        });
    }

    private static int bindFilter(PreparedStatement st, String q, String like, String g) throws SQLException {
        st.setString(1, q);
        st.setString(2, like);
        st.setString(3, like);
        st.setString(4, g);
        st.setString(5, g);
        return 6;
    }

    @Override
    public Optional<StoredUser> get(String userName) throws StoreUnavailableException {
        return with(false, c -> Optional.ofNullable(load(c, List.of(userName)).get(userName)));
    }

    @Override
    public List<String> groups() throws StoreUnavailableException {
        return with(false, c -> {
            List<String> out = new ArrayList<>();
            try (PreparedStatement st = c.prepareStatement(sql.groups)) {
                st.setQueryTimeout(queryTimeoutSeconds);
                try (ResultSet r = st.executeQuery()) {
                    while (r.next()) {
                        out.add(r.getString(1));
                    }
                }
            }
            return out;
        });
    }

    /** The users named, with every row of theirs; one not in any table is left out. */
    private Map<String, StoredUser> load(Connection c, List<String> userNames) throws SQLException {
        Map<String, StoredUser> out = new LinkedHashMap<>();
        if (userNames.isEmpty()) {
            return out;
        }
        Array names = c.createArrayOf("text", userNames.toArray());
        Map<String, List<AttributeItem>> checks = items(c, sql.checks, names);
        Map<String, List<AttributeItem>> replies = items(c, sql.replies, names);
        Map<String, List<String>> groups = new LinkedHashMap<>();
        try (PreparedStatement st = c.prepareStatement(sql.memberships)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            st.setArray(1, names);
            try (ResultSet r = st.executeQuery()) {
                while (r.next()) {
                    groups.computeIfAbsent(r.getString(1), k -> new ArrayList<>())
                            .add(r.getString(2));
                }
            }
        }
        Map<String, Object[]> infos = new LinkedHashMap<>();
        try (PreparedStatement st = c.prepareStatement(sql.infos)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            st.setArray(1, names);
            try (ResultSet r = st.executeQuery()) {
                while (r.next()) {
                    infos.put(r.getString(1), new Object[] {
                        r.getString(2),
                        instant(r.getTimestamp(3)),
                        instant(r.getTimestamp(4)),
                        instant(r.getTimestamp(5)),
                        r.getLong(6)
                    });
                }
            }
        }
        for (String n : userNames) {
            Object[] i = infos.get(n);
            if (i == null && !checks.containsKey(n) && !replies.containsKey(n) && !groups.containsKey(n)) {
                continue;
            }
            out.put(
                    n,
                    new StoredUser(
                            n,
                            i == null ? "" : (String) i[0],
                            groups.getOrDefault(n, List.of()),
                            checks.getOrDefault(n, List.of()),
                            replies.getOrDefault(n, List.of()),
                            i == null ? null : (Instant) i[1],
                            i == null ? null : (Instant) i[2],
                            i == null ? null : (Instant) i[3],
                            i == null ? 0 : (long) i[4]));
        }
        return out;
    }

    private Map<String, List<AttributeItem>> items(Connection c, String query, Array names) throws SQLException {
        Map<String, List<AttributeItem>> out = new LinkedHashMap<>();
        try (PreparedStatement st = c.prepareStatement(query)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            st.setArray(1, names);
            try (ResultSet r = st.executeQuery()) {
                while (r.next()) {
                    out.computeIfAbsent(r.getString(1), k -> new ArrayList<>())
                            .add(new AttributeItem(
                                    r.getString(2), r.getString(3).trim(), r.getString(4)));
                }
            }
        }
        return out;
    }

    private static Instant instant(Timestamp t) {
        return t == null ? null : t.toInstant();
    }

    @Override
    public long create(StoredUser user) throws StoreUnavailableException {
        return with(true, c -> {
            if (exists(c, user.name())) {
                throw new Refused(409, "a user " + user.name() + " exists already");
            }
            long version;
            try (PreparedStatement st = c.prepareStatement(sql.insertInfo)) {
                st.setQueryTimeout(queryTimeoutSeconds);
                st.setString(1, user.name());
                st.setString(2, user.fullName());
                st.setTimestamp(3, hasPassword(user.checks()) ? Timestamp.from(Instant.now()) : null);
                version = returned(st, () -> new Refused(409, "a user " + user.name() + " exists already"));
            }
            write(c, user, false);
            return version;
        });
    }

    @Override
    public long replace(StoredUser user, long version, boolean keepPassword) throws StoreUnavailableException {
        return with(true, c -> {
            lock(c, user.name(), version);
            write(c, user, keepPassword);
            try (PreparedStatement st = c.prepareStatement(keepPassword ? sql.updateInfo : sql.updateInfoAndPassword)) {
                st.setQueryTimeout(queryTimeoutSeconds);
                int i = 1;
                st.setString(i++, user.fullName());
                if (!keepPassword) {
                    st.setTimestamp(i++, hasPassword(user.checks()) ? Timestamp.from(Instant.now()) : null);
                }
                st.setString(i, user.name());
                return returned(st, () -> new Refused(404, "no user " + user.name()));
            }
        });
    }

    @Override
    public void delete(String userName, long version) throws StoreUnavailableException {
        with(true, c -> {
            lock(c, userName, version);
            for (String statement : sql.deleteUser) {
                try (PreparedStatement st = c.prepareStatement(statement)) {
                    st.setQueryTimeout(queryTimeoutSeconds);
                    st.setString(1, userName);
                    st.executeUpdate();
                }
            }
            return null;
        });
    }

    /**
     * The user's version under a row lock, checked against {@code version}: 404 when the user has no row anywhere,
     * 412 when another change came first. A user written by hand gets its row here, at version 0.
     */
    private long lock(Connection c, String userName, long version) throws SQLException {
        if (!exists(c, userName)) {
            throw new Refused(404, "no user " + userName);
        }
        try (PreparedStatement st = c.prepareStatement(sql.claimInfo)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            st.setString(1, userName);
            st.executeUpdate();
        }
        try (PreparedStatement st = c.prepareStatement(sql.lockInfo)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            st.setString(1, userName);
            try (ResultSet r = st.executeQuery()) {
                if (!r.next()) { // deleted while this waited for its lock
                    throw new Refused(404, "no user " + userName);
                }
                long current = r.getLong(1);
                if (current != version) {
                    throw new Refused(
                            412, userName + " was changed meanwhile (version " + current + ", not " + version + ")");
                }
                return current;
            }
        }
    }

    /** The version a {@code RETURNING version} statement gave; {@code none} when it touched no row. */
    private static long returned(PreparedStatement st, Supplier<Refused> none) throws SQLException {
        try (ResultSet r = st.executeQuery()) {
            if (!r.next()) {
                throw none.get();
            }
            return r.getLong(1);
        }
    }

    private boolean exists(Connection c, String userName) throws SQLException {
        try (PreparedStatement st = c.prepareStatement(sql.exists)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            st.setString(1, userName);
            try (ResultSet r = st.executeQuery()) {
                return r.next();
            }
        }
    }

    /** The user's rows replaced by {@code user}'s; {@code keepPassword}: its password rows stay. */
    private void write(Connection c, StoredUser user, boolean keepPassword) throws SQLException {
        String n = user.name();
        delete(c, keepPassword ? sql.deleteChecksButPasswords : sql.deleteChecks, n);
        delete(c, sql.deleteReplies, n);
        delete(c, sql.deleteMemberships, n);
        insert(
                c,
                sql.insertCheck,
                n,
                keepPassword
                        ? user.checks().stream().filter(i -> !isPassword(i)).toList()
                        : user.checks());
        insert(c, sql.insertReply, n, user.replies());
        try (PreparedStatement st = c.prepareStatement(sql.insertMembership)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            int priority = 1;
            for (String g : user.groups()) {
                st.setString(1, n);
                st.setString(2, g);
                st.setInt(3, priority++);
                st.addBatch();
            }
            st.executeBatch();
        }
    }

    private void delete(Connection c, String statement, String userName) throws SQLException {
        try (PreparedStatement st = c.prepareStatement(statement)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            st.setString(1, userName);
            st.executeUpdate();
        }
    }

    private void insert(Connection c, String statement, String userName, List<AttributeItem> items)
            throws SQLException {
        try (PreparedStatement st = c.prepareStatement(statement)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            for (AttributeItem i : items) {
                st.setString(1, userName);
                st.setString(2, i.attribute());
                st.setString(3, i.op());
                st.setString(4, i.value());
                st.addBatch();
            }
            st.executeBatch();
        }
    }

    static boolean isPassword(AttributeItem item) {
        return item.attribute().regionMatches(true, Math.max(0, item.attribute().length() - 9), "-Password", 0, 9);
    }

    private static boolean hasPassword(List<AttributeItem> checks) {
        return checks.stream().anyMatch(WritableSqlStore::isPassword);
    }

    // ---- groups ----

    @Override
    public List<StoredGroup> groupList() throws StoreUnavailableException {
        return with(false, c -> new ArrayList<>(loadGroups(c, null).values()));
    }

    @Override
    public Optional<StoredGroup> group(String groupName) throws StoreUnavailableException {
        return with(false, c -> Optional.ofNullable(loadGroups(c, groupName).get(groupName)));
    }

    /** Every group, or only {@code only}: its items, members and version. */
    private Map<String, StoredGroup> loadGroups(Connection c, String only) throws SQLException {
        boolean one = only != null;
        Map<String, List<AttributeItem>> checks = storedGroupItems(c, one ? sql.groupChecksOf : sql.groupChecks, only);
        Map<String, List<AttributeItem>> replies =
                storedGroupItems(c, one ? sql.groupRepliesOf : sql.groupReplies, only);
        Map<String, Long> members = new LinkedHashMap<>();
        try (PreparedStatement st = c.prepareStatement(one ? sql.membersOf : sql.members)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            if (only != null) {
                st.setString(1, only);
            }
            try (ResultSet r = st.executeQuery()) {
                while (r.next()) {
                    members.put(r.getString(1), r.getLong(2));
                }
            }
        }
        Map<String, Object[]> infos = new LinkedHashMap<>();
        try (PreparedStatement st = c.prepareStatement(one ? sql.groupInfosOf : sql.groupInfos)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            if (only != null) {
                st.setString(1, only);
            }
            try (ResultSet r = st.executeQuery()) {
                while (r.next()) {
                    infos.put(r.getString(1), new Object[] {instant(r.getTimestamp(2)), r.getLong(3)});
                }
            }
        }
        java.util.TreeSet<String> names = new java.util.TreeSet<>();
        names.addAll(checks.keySet());
        names.addAll(replies.keySet());
        names.addAll(members.keySet());
        names.addAll(infos.keySet());
        Map<String, StoredGroup> out = new LinkedHashMap<>();
        for (String n : names) {
            Object[] i = infos.get(n);
            out.put(
                    n,
                    new StoredGroup(
                            n,
                            checks.getOrDefault(n, List.of()),
                            replies.getOrDefault(n, List.of()),
                            members.getOrDefault(n, 0L),
                            i == null ? null : (Instant) i[0],
                            i == null ? 0 : (long) i[1]));
        }
        return out;
    }

    private Map<String, List<AttributeItem>> storedGroupItems(Connection c, String query, String only)
            throws SQLException {
        Map<String, List<AttributeItem>> out = new LinkedHashMap<>();
        try (PreparedStatement st = c.prepareStatement(query)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            if (only != null) {
                st.setString(1, only);
            }
            try (ResultSet r = st.executeQuery()) {
                while (r.next()) {
                    out.computeIfAbsent(r.getString(1), k -> new ArrayList<>())
                            .add(new AttributeItem(
                                    r.getString(2), r.getString(3).trim(), r.getString(4)));
                }
            }
        }
        return out;
    }

    @Override
    public long createGroup(StoredGroup group) throws StoreUnavailableException {
        return with(true, c -> {
            if (groupExists(c, group.name())) {
                throw new Refused(409, "a group " + group.name() + " exists already");
            }
            long version;
            try (PreparedStatement st = c.prepareStatement(sql.insertGroupInfo)) {
                st.setQueryTimeout(queryTimeoutSeconds);
                st.setString(1, group.name());
                version = returned(st, () -> new Refused(409, "a group " + group.name() + " exists already"));
            }
            writeGroup(c, group);
            return version;
        });
    }

    @Override
    public long replaceGroup(StoredGroup group, long version) throws StoreUnavailableException {
        return with(true, c -> {
            lockGroup(c, group.name(), version);
            writeGroup(c, group);
            try (PreparedStatement st = c.prepareStatement(sql.updateGroupInfo)) {
                st.setQueryTimeout(queryTimeoutSeconds);
                st.setString(1, group.name());
                return returned(st, () -> new Refused(404, "no group " + group.name()));
            }
        });
    }

    @Override
    public void deleteGroup(String groupName, long version) throws StoreUnavailableException {
        with(true, c -> {
            lockGroup(c, groupName, version);
            try (PreparedStatement st = c.prepareStatement(sql.touchMembers)) {
                st.setQueryTimeout(queryTimeoutSeconds);
                st.setString(1, groupName);
                st.executeUpdate();
            }
            for (String statement : sql.deleteGroup) {
                try (PreparedStatement st = c.prepareStatement(statement)) {
                    st.setQueryTimeout(queryTimeoutSeconds);
                    st.setString(1, groupName);
                    st.executeUpdate();
                }
            }
            return null;
        });
    }

    private boolean groupExists(Connection c, String groupName) throws SQLException {
        try (PreparedStatement st = c.prepareStatement(sql.groupExists)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            st.setString(1, groupName);
            try (ResultSet r = st.executeQuery()) {
                return r.next();
            }
        }
    }

    /** As {@link #lock} for a group: 404 when it is nowhere, 412 when another change came first. */
    private long lockGroup(Connection c, String groupName, long version) throws SQLException {
        if (!groupExists(c, groupName)) {
            throw new Refused(404, "no group " + groupName);
        }
        try (PreparedStatement st = c.prepareStatement(sql.claimGroupInfo)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            st.setString(1, groupName);
            st.executeUpdate();
        }
        try (PreparedStatement st = c.prepareStatement(sql.lockGroupInfo)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            st.setString(1, groupName);
            try (ResultSet r = st.executeQuery()) {
                if (!r.next()) { // deleted while this waited for its lock
                    throw new Refused(404, "no group " + groupName);
                }
                long current = r.getLong(1);
                if (current != version) {
                    throw new Refused(
                            412, groupName + " was changed meanwhile (version " + current + ", not " + version + ")");
                }
                return current;
            }
        }
    }

    private void writeGroup(Connection c, StoredGroup group) throws SQLException {
        for (String statement : sql.deleteGroupItems) {
            try (PreparedStatement st = c.prepareStatement(statement)) {
                st.setQueryTimeout(queryTimeoutSeconds);
                st.setString(1, group.name());
                st.executeUpdate();
            }
        }
        insertGroup(c, sql.insertGroupCheck, group.name(), group.checks());
        insertGroup(c, sql.insertGroupReply, group.name(), group.replies());
    }

    private void insertGroup(Connection c, String statement, String groupName, List<AttributeItem> items)
            throws SQLException {
        try (PreparedStatement st = c.prepareStatement(statement)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            for (AttributeItem i : items) {
                st.setString(1, groupName);
                st.setString(2, i.attribute());
                st.setString(3, i.op());
                st.setString(4, i.value());
                st.addBatch();
            }
            st.executeBatch();
        }
    }
}

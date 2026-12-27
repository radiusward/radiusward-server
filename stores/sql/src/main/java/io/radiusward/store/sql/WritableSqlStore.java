/*
 * Copyright 2026 The radiusward Authors
 * SPDX-License-Identifier: Apache-2.0
 */
package io.radiusward.store.sql;

import io.radiusward.auth.AttributeItem;
import io.radiusward.auth.EditableStore;
import io.radiusward.auth.MacAddress;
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
import java.util.TreeSet;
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
        if (!MacAddress.FORMATS.contains(macFormat)) {
            throw new IllegalArgumentException(
                    "auth.store." + name + ".mac.format: one of " + String.join(", ", MacAddress.FORMATS));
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
                            case PEOPLE -> " AND n.username !~ '" + MacAddress.PATTERN + "'";
                            case DEVICES -> " AND n.username ~ '" + MacAddress.PATTERN + "'";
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
        final String members = "SELECT groupname, count(*) FROM (SELECT DISTINCT groupname, username FROM " + userGroup
                + ") m GROUP BY groupname"; // several times faster than count(DISTINCT username)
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
        return list(query, group, kind, limit, after, true);
    }

    @Override
    public Page listUncounted(String query, String group, Kind kind, int limit, String after)
            throws StoreUnavailableException {
        return list(query, group, kind, limit, after, false);
    }

    private Page list(String query, String group, Kind kind, int limit, String after, boolean counted)
            throws StoreUnavailableException {
        String q = query == null ? "" : query.strip();
        String g = group == null ? "" : group.strip();
        String like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
        int k = (kind == null ? Kind.ALL : kind).ordinal();
        int size = Math.max(1, limit);
        return with(false, c -> {
            long total = counted ? count(c, k, q, like, g) : -1;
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

    private long count(Connection c, int kind, String q, String like, String g) throws SQLException {
        try (PreparedStatement st = c.prepareStatement(sql.count.get(kind))) {
            st.setQueryTimeout(queryTimeoutSeconds);
            bindFilter(st, q, like, g);
            try (ResultSet r = st.executeQuery()) {
                r.next();
                return r.getLong(1);
            }
        }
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
            query(c, sql.groups, st -> {}, r -> out.add(r.getString(1)));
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
        Bind byNames = st -> st.setArray(1, names);
        Map<String, List<AttributeItem>> checks = items(c, sql.checks, byNames);
        Map<String, List<AttributeItem>> replies = items(c, sql.replies, byNames);
        Map<String, List<String>> groups = new LinkedHashMap<>();
        Map<String, Info> infos = new LinkedHashMap<>();
        query(
                c,
                sql.memberships,
                byNames,
                r -> groups.computeIfAbsent(r.getString(1), k -> new ArrayList<>())
                        .add(r.getString(2)));
        query(c, sql.infos, byNames, r -> infos.put(r.getString(1), Info.of(r)));
        for (String n : userNames) {
            Info i = infos.getOrDefault(n, Info.NONE);
            if (i == Info.NONE && !checks.containsKey(n) && !replies.containsKey(n) && !groups.containsKey(n)) {
                continue;
            }
            out.put(
                    n,
                    new StoredUser(
                            n,
                            i.fullName(),
                            groups.getOrDefault(n, List.of()),
                            checks.getOrDefault(n, List.of()),
                            replies.getOrDefault(n, List.of()),
                            i.passwordSetAt(),
                            i.created(),
                            i.changed(),
                            i.version()));
        }
        return out;
    }

    /** A user's row in {@code radiusward_user}; {@link #NONE} for one written by hand, which has none yet. */
    private record Info(String fullName, Instant passwordSetAt, Instant created, Instant changed, long version) {
        static final Info NONE = new Info("", null, null, null, 0);

        /** From {@code username, full_name, password_set_at, created_at, changed_at, version}. */
        static Info of(ResultSet r) throws SQLException {
            return new Info(
                    r.getString(2),
                    instant(r.getTimestamp(3)),
                    instant(r.getTimestamp(4)),
                    instant(r.getTimestamp(5)),
                    r.getLong(6));
        }
    }

    /** A group's row in {@code radiusward_group}; {@link #NONE} for one that has none yet. */
    private record GroupInfo(Instant changed, long version) {
        static final GroupInfo NONE = new GroupInfo(null, 0);
    }

    /** How a query's parameters are set. */
    @FunctionalInterface
    private interface Bind {
        void to(PreparedStatement st) throws SQLException;
    }

    /** What is done with each row a query answers. */
    @FunctionalInterface
    private interface Row {
        void read(ResultSet r) throws SQLException;
    }

    private void query(Connection c, String query, Bind bind, Row row) throws SQLException {
        try (PreparedStatement st = c.prepareStatement(query)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            bind.to(st);
            try (ResultSet r = st.executeQuery()) {
                while (r.next()) {
                    row.read(r);
                }
            }
        }
    }

    /** Check or reply items by their user or group, from {@code owner, attribute, op, value} rows, in their order. */
    private Map<String, List<AttributeItem>> items(Connection c, String query, Bind bind) throws SQLException {
        Map<String, List<AttributeItem>> out = new LinkedHashMap<>();
        query(
                c,
                query,
                bind,
                r -> out.computeIfAbsent(r.getString(1), k -> new ArrayList<>())
                        .add(new AttributeItem(r.getString(2), r.getString(3).trim(), r.getString(4))));
        return out;
    }

    /** A statement with one parameter, a user's or group's name. */
    private void update(Connection c, String statement, String name) throws SQLException {
        try (PreparedStatement st = c.prepareStatement(statement)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            st.setString(1, name);
            st.executeUpdate();
        }
    }

    /** Whether a query with one parameter, a name, answers a row. */
    private boolean present(Connection c, String query, String name) throws SQLException {
        try (PreparedStatement st = c.prepareStatement(query)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            st.setString(1, name);
            try (ResultSet r = st.executeQuery()) {
                return r.next();
            }
        }
    }

    /** {@code items} as rows of {@code owner}, a user or a group, in their order. */
    private void insertItems(Connection c, String statement, String owner, List<AttributeItem> items)
            throws SQLException {
        try (PreparedStatement st = c.prepareStatement(statement)) {
            st.setQueryTimeout(queryTimeoutSeconds);
            for (AttributeItem i : items) {
                st.setString(1, owner);
                st.setString(2, i.attribute());
                st.setString(3, i.op());
                st.setString(4, i.value());
                st.addBatch();
            }
            st.executeBatch();
        }
    }

    private static Instant instant(Timestamp t) {
        return t == null ? null : t.toInstant();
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

    /** What {@link #lock} locks: a user or a group, by its statements. */
    private record Kept(String what, String exists, String claim, String lock) {}

    private Kept user() {
        return new Kept("user", sql.exists, sql.claimInfo, sql.lockInfo);
    }

    private Kept group() {
        return new Kept("group", sql.groupExists, sql.claimGroupInfo, sql.lockGroupInfo);
    }

    /**
     * A user's or group's version under a row lock, checked against {@code version}: 404 when it has no row anywhere
     * or was deleted while this waited, 412 when another change came first. One written by hand gets its row here, at
     * version 0.
     */
    private long lock(Connection c, Kept kept, String name, long version) throws SQLException {
        if (!present(c, kept.exists(), name)) {
            throw new Refused(404, "no " + kept.what() + " " + name);
        }
        update(c, kept.claim(), name);
        try (PreparedStatement st = c.prepareStatement(kept.lock())) {
            st.setQueryTimeout(queryTimeoutSeconds);
            st.setString(1, name);
            try (ResultSet r = st.executeQuery()) {
                if (!r.next()) { // deleted while this waited for its lock
                    throw new Refused(404, "no " + kept.what() + " " + name);
                }
                long current = r.getLong(1);
                if (current != version) {
                    throw new Refused(
                            412, name + " was changed meanwhile (version " + current + ", not " + version + ")");
                }
                return current;
            }
        }
    }

    // ---- users ----

    @Override
    public long create(StoredUser user) throws StoreUnavailableException {
        return with(true, c -> {
            if (present(c, sql.exists, user.name())) {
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
            lock(c, user(), user.name(), version);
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
            lock(c, user(), userName, version);
            for (String statement : sql.deleteUser) {
                update(c, statement, userName);
            }
            return null;
        });
    }

    /** The user's rows replaced by {@code user}'s; {@code keepPassword}: its password rows stay. */
    private void write(Connection c, StoredUser user, boolean keepPassword) throws SQLException {
        String n = user.name();
        update(c, keepPassword ? sql.deleteChecksButPasswords : sql.deleteChecks, n);
        update(c, sql.deleteReplies, n);
        update(c, sql.deleteMemberships, n);
        insertItems(
                c,
                sql.insertCheck,
                n,
                keepPassword
                        ? user.checks().stream().filter(i -> !i.isPassword()).toList()
                        : user.checks());
        insertItems(c, sql.insertReply, n, user.replies());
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

    private static boolean hasPassword(List<AttributeItem> checks) {
        return checks.stream().anyMatch(AttributeItem::isPassword);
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
        Bind bind = st -> {
            if (one) {
                st.setString(1, only);
            }
        };
        Map<String, List<AttributeItem>> checks = items(c, one ? sql.groupChecksOf : sql.groupChecks, bind);
        Map<String, List<AttributeItem>> replies = items(c, one ? sql.groupRepliesOf : sql.groupReplies, bind);
        Map<String, Long> members = new LinkedHashMap<>();
        Map<String, GroupInfo> infos = new LinkedHashMap<>();
        query(c, one ? sql.membersOf : sql.members, bind, r -> members.put(r.getString(1), r.getLong(2)));
        query(
                c,
                one ? sql.groupInfosOf : sql.groupInfos,
                bind,
                r -> infos.put(r.getString(1), new GroupInfo(instant(r.getTimestamp(2)), r.getLong(3))));
        TreeSet<String> names = new TreeSet<>();
        names.addAll(checks.keySet());
        names.addAll(replies.keySet());
        names.addAll(members.keySet());
        names.addAll(infos.keySet());
        Map<String, StoredGroup> out = new LinkedHashMap<>();
        for (String n : names) {
            GroupInfo i = infos.getOrDefault(n, GroupInfo.NONE);
            out.put(
                    n,
                    new StoredGroup(
                            n,
                            checks.getOrDefault(n, List.of()),
                            replies.getOrDefault(n, List.of()),
                            members.getOrDefault(n, 0L),
                            i.changed(),
                            i.version()));
        }
        return out;
    }

    @Override
    public long createGroup(StoredGroup group) throws StoreUnavailableException {
        return with(true, c -> {
            if (present(c, sql.groupExists, group.name())) {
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
            lock(c, group(), group.name(), version);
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
            lock(c, group(), groupName, version);
            update(c, sql.touchMembers, groupName);
            for (String statement : sql.deleteGroup) {
                update(c, statement, groupName);
            }
            return null;
        });
    }

    private void writeGroup(Connection c, StoredGroup group) throws SQLException {
        for (String statement : sql.deleteGroupItems) {
            update(c, statement, group.name());
        }
        insertItems(c, sql.insertGroupCheck, group.name(), group.checks());
        insertItems(c, sql.insertGroupReply, group.name(), group.replies());
    }
}

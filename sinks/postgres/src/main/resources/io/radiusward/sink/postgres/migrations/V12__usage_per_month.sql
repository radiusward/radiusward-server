-- radiusward PostgreSQL sink, schema version 12: each user's use per month, kept as the sessions change, so the use of a
-- month is one row per user rather than every session that started in it (docs/operations/export.md).
--
-- A session counts whole in the month it started (UTC), as "the sessions that started in the period" do: one session,
-- its time online (session_seconds, else from its start to its stop or last record) and its data each way. Sessions
-- without a user name or a start are left out, as such a reading leaves them out.
CREATE TABLE accounting_usage_month (
    month           date NOT NULL, -- its first day
    virtual_server  text NOT NULL,
    user_name       text NOT NULL,
    sessions        bigint NOT NULL,
    seconds         bigint NOT NULL,
    input_octets    bigint NOT NULL,
    output_octets   bigint NOT NULL,
    PRIMARY KEY (month, virtual_server, user_name)
);

-- Kept by the statement that writes a batch of sessions: once per statement, with what it inserted or changed, the
-- new values added and the old ones taken away (a session moves when its start or user becomes known). The purge of
-- old sessions takes nothing away: the use of a past month stays when its sessions are no longer kept.
CREATE FUNCTION accounting_usage_month_apply() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' THEN
        INSERT INTO accounting_usage_month AS u
            (month, virtual_server, user_name, sessions, seconds, input_octets, output_octets)
        SELECT date_trunc('month', started_at AT TIME ZONE 'UTC')::date, COALESCE(virtual_server, 'default'), user_name, count(*),
               sum(COALESCE(session_seconds,
                   extract(epoch FROM COALESCE(stopped_at, last_received_at) - started_at)::bigint)),
               sum(input_octets), sum(output_octets)
        FROM inserted
        WHERE started_at IS NOT NULL AND user_name IS NOT NULL
        GROUP BY 1, 2, 3
        ON CONFLICT (month, virtual_server, user_name) DO UPDATE SET
            sessions = u.sessions + EXCLUDED.sessions,
            seconds = u.seconds + EXCLUDED.seconds,
            input_octets = u.input_octets + EXCLUDED.input_octets,
            output_octets = u.output_octets + EXCLUDED.output_octets;
    ELSE
        INSERT INTO accounting_usage_month AS u
            (month, virtual_server, user_name, sessions, seconds, input_octets, output_octets)
        SELECT month, virtual_server, user_name, sum(n), sum(s), sum(i), sum(o)
        FROM (
            SELECT date_trunc('month', started_at AT TIME ZONE 'UTC')::date AS month, COALESCE(virtual_server, 'default') AS virtual_server,
                   user_name, 1 AS n,
                   COALESCE(session_seconds,
                       extract(epoch FROM COALESCE(stopped_at, last_received_at) - started_at)::bigint) AS s,
                   input_octets AS i, output_octets AS o
            FROM updated_new WHERE started_at IS NOT NULL AND user_name IS NOT NULL
            UNION ALL
            SELECT date_trunc('month', started_at AT TIME ZONE 'UTC')::date, COALESCE(virtual_server, 'default'), user_name, -1,
                   -COALESCE(session_seconds,
                       extract(epoch FROM COALESCE(stopped_at, last_received_at) - started_at)::bigint),
                   -input_octets, -output_octets
            FROM updated_old WHERE started_at IS NOT NULL AND user_name IS NOT NULL
        ) change
        GROUP BY 1, 2, 3
        HAVING sum(n) <> 0 OR sum(s) <> 0 OR sum(i) <> 0 OR sum(o) <> 0
        ON CONFLICT (month, virtual_server, user_name) DO UPDATE SET
            sessions = u.sessions + EXCLUDED.sessions,
            seconds = u.seconds + EXCLUDED.seconds,
            input_octets = u.input_octets + EXCLUDED.input_octets,
            output_octets = u.output_octets + EXCLUDED.output_octets;
    END IF;
    RETURN NULL;
END
$$;

CREATE TRIGGER accounting_usage_month_inserted AFTER INSERT ON accounting_session
    REFERENCING NEW TABLE AS inserted FOR EACH STATEMENT EXECUTE FUNCTION accounting_usage_month_apply();
CREATE TRIGGER accounting_usage_month_updated AFTER UPDATE ON accounting_session
    REFERENCING OLD TABLE AS updated_old NEW TABLE AS updated_new FOR EACH STATEMENT
    EXECUTE FUNCTION accounting_usage_month_apply();

-- The sessions kept so far, summed once.
INSERT INTO accounting_usage_month (month, virtual_server, user_name, sessions, seconds, input_octets, output_octets)
SELECT date_trunc('month', started_at AT TIME ZONE 'UTC')::date, COALESCE(virtual_server, 'default'), user_name, count(*),
       sum(COALESCE(session_seconds, extract(epoch FROM COALESCE(stopped_at, last_received_at) - started_at)::bigint)),
       sum(input_octets), sum(output_octets)
FROM accounting_session
WHERE started_at IS NOT NULL AND user_name IS NOT NULL
GROUP BY 1, 2, 3;

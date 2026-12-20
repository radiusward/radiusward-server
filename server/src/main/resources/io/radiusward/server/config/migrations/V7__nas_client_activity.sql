-- What each NAS entry sent and was answered, per RADIUS server (ADR 0075), written by each server every
-- config.sql.activity from its own counters, so any server's API answers for all of them and the totals survive a
-- restart. A fill factor below 100 lets an update stay on its page (a HOT update): the rows change, the keys do not.
CREATE TABLE nas_client_activity (
    server_id integer NOT NULL,
    name text NOT NULL,
    access bigint NOT NULL DEFAULT 0,
    accounting bigint NOT NULL DEFAULT 0,
    accepted bigint NOT NULL DEFAULT 0,
    rejected bigint NOT NULL DEFAULT 0,
    last_seen timestamptz,
    last_from text,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, name)
) WITH (fillfactor = 70);

-- The recent senders that are no NAS entry of the virtual server they sent to, per RADIUS server; rows not seen for a
-- day are removed, so a flood of unknown traffic cannot grow it past each server's 64 per receiving thread.
CREATE TABLE nas_unknown_sender (
    server_id integer NOT NULL,
    address text NOT NULL,
    virtual_server text NOT NULL,
    kind text NOT NULL,
    requests bigint NOT NULL,
    last_seen timestamptz NOT NULL,
    nas_identifier text NOT NULL DEFAULT '',
    PRIMARY KEY (server_id, address, virtual_server)
) WITH (fillfactor = 70);

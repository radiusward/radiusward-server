-- The devices seen behind each NAS entry that tells them apart by the MAC in Called-Station-Id, per RADIUS server
-- (ADR 0077), written with the NAS activity every config.sql.activity: only rows that changed. A device not heard from
-- for 30 days is removed. A fill factor below 100 lets an update stay on its page (a HOT update).
CREATE TABLE nas_device_activity (
    server_id integer NOT NULL,
    nas text NOT NULL,
    mac text NOT NULL,
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    last_from text NOT NULL DEFAULT '',
    access bigint NOT NULL DEFAULT 0,
    accounting bigint NOT NULL DEFAULT 0,
    accepted bigint NOT NULL DEFAULT 0,
    rejected bigint NOT NULL DEFAULT 0,
    refused bigint NOT NULL DEFAULT 0,
    secret text NOT NULL DEFAULT 'current',
    PRIMARY KEY (server_id, nas, mac)
) WITH (fillfactor = 70);

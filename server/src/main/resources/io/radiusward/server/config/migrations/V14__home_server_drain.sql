-- Home servers taken out of their pools for maintenance (ADR 0079): drained through /proxy/homes/{name}/drain, read by every
-- RADIUS server at each config.sql.poll and kept over restarts. Home server names are unique across virtual servers.
CREATE TABLE home_server_drain (
    home text PRIMARY KEY,
    drained_by text NOT NULL DEFAULT '',
    drained_at timestamptz NOT NULL DEFAULT now()
);

-- What each RADIUS server's proxies do (S13): per proxy (named by the first virtual server that uses it), its realms,
-- pools, home servers with their status checks and counts, and the realms found in DNS, as JSON text written by that
-- server when it changes and at least every minute, so any server's API answers for all of them.
CREATE TABLE server_proxy_state (
    server_id integer NOT NULL,
    proxy text NOT NULL,
    report text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, proxy)
);

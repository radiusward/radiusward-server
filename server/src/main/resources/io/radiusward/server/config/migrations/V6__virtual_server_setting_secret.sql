-- A virtual server's secret settings (ADR 0074, V6e): an identity store's password, an LDAP bind password, an HTTP
-- store's token, a home server's secret and the like, sealed with AES-256-GCM under config.secrets.key-file and bound to the virtual server
-- and the key, as a NAS entry's secrets (V5): the database never holds them in clear, and the API never returns them.
CREATE TABLE virtual_server_setting_secret (
    name text NOT NULL REFERENCES virtual_server (name) ON DELETE CASCADE,
    key text NOT NULL CHECK (key ~ '^(auth|proxy)\.[A-Za-z0-9._-]+$'),
    secret bytea NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (name, key)
);

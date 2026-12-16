-- A virtual server's catch-all shared secret (ADR 0074, V6b), sealed with AES-256-GCM under the RADIUS servers'
-- config.secrets.key-file: the database never holds it in clear. During a rotation the previous one is accepted
-- until previous_until.
CREATE TABLE virtual_server_secret (
    name text PRIMARY KEY REFERENCES virtual_server (name) ON DELETE CASCADE,
    secret bytea NOT NULL,
    previous bytea,
    previous_until timestamptz,
    changed_at timestamptz NOT NULL DEFAULT now(),
    CHECK ((previous IS NULL) = (previous_until IS NULL))
);

-- NAS entries of the configuration database (ADR 0075): every key a file's nas.<name>.* takes, without the prefix,
-- and their secrets sealed apart, as a catch-all's (V2).
CREATE SEQUENCE nas_client_version;

CREATE TABLE nas_client (
    name text PRIMARY KEY CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$'),
    settings jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(settings) = 'object'),
    version bigint NOT NULL DEFAULT nextval('nas_client_version'),
    changed_at timestamptz NOT NULL DEFAULT now(),
    changed_by text NOT NULL DEFAULT ''
);

-- AES-256-GCM under config.secrets.key-file, bound to the entry and the key: never readable from the database alone.
CREATE TABLE nas_client_secret (
    name text NOT NULL REFERENCES nas_client (name) ON DELETE CASCADE,
    key text NOT NULL CHECK (key IN ('secret', 'radsec.secret', 'dtls.secret', 'tacacs.key', 'coa.secret')),
    secret bytea NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (name, key)
);

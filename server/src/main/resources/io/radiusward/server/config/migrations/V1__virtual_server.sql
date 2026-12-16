-- Virtual servers defined in the configuration database (ADR 0074, V6a): the same keys a file's
-- virtual-server.<name>.* has, without the prefix, as one JSON object of strings, numbers and booleans.
CREATE SEQUENCE virtual_server_version;
CREATE TABLE virtual_server (
    name text PRIMARY KEY CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,30}$' AND name <> 'default'),
    settings jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(settings) = 'object'),
    version bigint NOT NULL DEFAULT nextval('virtual_server_version'),
    changed_at timestamptz NOT NULL DEFAULT now(),
    changed_by text NOT NULL DEFAULT ''
);

-- What each RADIUS server has loaded (ADR 0080): its TACACS+ rules file (rule count, SHA-256, when loaded, the last
-- change refused and why) and its NAS entries (how many, a checksum without secrets, since when), as JSON text written
-- by that server when it changes and at least every minute, so any server's API compares all of them.
CREATE TABLE server_loaded_state (
    server_id integer NOT NULL,
    what text NOT NULL,
    report text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, what)
);

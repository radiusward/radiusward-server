-- What each RADIUS server loaded for each TLS context it serves (ADR 0076, C3): its report as JSON, by use (eap,
-- radsec, tacacs, and a virtual server's own as radsec:<name>, ...), written by that server when it changes and at
-- least every minute, so any server's API answers for all of them and a server that stopped writing shows as stale.
CREATE TABLE server_tls_state (
    server_id integer NOT NULL,
    use text NOT NULL,
    report text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, use)
);

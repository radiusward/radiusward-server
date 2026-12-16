-- Every port of every virtual server as each RADIUS server reports it on each check (ADR 0074, V6d), so a client of
-- the API needs neither the list of servers nor a route to each. A row older than three checks: that server stopped
-- reporting.
CREATE TABLE server_port_state (
    server_id integer NOT NULL,
    virtual_server text NOT NULL,
    transport text NOT NULL,
    address text NOT NULL,
    port integer NOT NULL,
    state text NOT NULL,
    error text,
    requests_per_minute bigint,
    exposed boolean,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, virtual_server, transport, port)
);

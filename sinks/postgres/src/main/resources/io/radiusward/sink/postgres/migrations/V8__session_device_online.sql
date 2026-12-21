-- radiusward PostgreSQL sink, schema version 8: the open sessions of each device behind a NAS entry (ADR 0077), as a
-- RADIUS server counts them for "guests per access point": one entry per open session, so the count reads only the
-- open sessions of one virtual server's devices. CONCURRENTLY is not used: migrations run in a transaction.
CREATE INDEX accounting_session_device_online ON accounting_session (virtual_server, nas_device)
    WHERE stopped_at IS NULL AND nas_device IS NOT NULL;

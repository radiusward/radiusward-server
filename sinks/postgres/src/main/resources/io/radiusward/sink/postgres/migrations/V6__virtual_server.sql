-- ADR 0074, V4b: the virtual server a session's requests and an event arrived on. Rows from before virtual servers
-- were default's. Nullable, as the staging tables copy the columns: a closure without an event of its own does not
-- know it, and the upsert keeps the stored value then.
ALTER TABLE accounting_session ADD COLUMN virtual_server text DEFAULT 'default';
ALTER TABLE accounting_event ADD COLUMN virtual_server text DEFAULT 'default';

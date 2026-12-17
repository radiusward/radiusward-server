-- ADR 0074: the virtual server whose listener a TACACS+ device reached. Records from before RADIUS servers named it
-- were default's.
ALTER TABLE tacacs_accounting ADD COLUMN virtual_server text DEFAULT 'default';

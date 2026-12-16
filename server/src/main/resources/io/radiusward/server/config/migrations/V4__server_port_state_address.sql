-- The port state's key gains the address (ADR 0074): a virtual server moved to another address on the same port is
-- two rows while the old one drains, not one lost to the other.
ALTER TABLE server_port_state DROP CONSTRAINT server_port_state_pkey;
ALTER TABLE server_port_state ADD PRIMARY KEY (server_id, virtual_server, transport, address, port);

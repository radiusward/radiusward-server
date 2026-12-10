-- radiusward PostgreSQL sink, schema version 5: TACACS+ accounting records (ADR 0070), the audit trail of device
-- administration, written in every storage mode

CREATE TABLE tacacs_accounting (
    event_id         uuid PRIMARY KEY,         -- the record key: identical for every resend of the record
    log_position     bigint NOT NULL,
    committed_at     timestamptz NOT NULL,
    device_id        integer NOT NULL,         -- the device's NAS entry
    server_id        integer NOT NULL,
    record           text NOT NULL,            -- start | stop | watchdog | update
    flags            smallint NOT NULL,
    user_name        text,
    port             text,
    remote_address   text,
    privilege_level  smallint NOT NULL,
    authen_method    smallint NOT NULL,
    authen_type      smallint NOT NULL,
    authen_service   smallint NOT NULL,
    task_id          text,
    service          text,
    cmd              text,
    arguments        text[] NOT NULL           -- every argument in order, name=value or name*value
);

CREATE INDEX tacacs_accounting_user ON tacacs_accounting (user_name, committed_at);
CREATE INDEX tacacs_accounting_device ON tacacs_accounting (device_id, committed_at);
CREATE INDEX tacacs_accounting_task ON tacacs_accounting (device_id, task_id);
CREATE INDEX tacacs_accounting_committed ON tacacs_accounting (committed_at);

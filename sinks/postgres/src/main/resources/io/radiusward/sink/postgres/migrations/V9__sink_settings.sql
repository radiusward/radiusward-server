-- what each PostgreSQL sink keeps and for how long, written by the sink when it starts, for readers of this
-- database (the console's Accounting pages); 0 seconds: kept for good
CREATE TABLE sink_settings (
    sink                        text PRIMARY KEY,
    mode                        text NOT NULL,       -- sessions | sessions+events
    events_retention_seconds    bigint NOT NULL,     -- accounting_event, by day partition
    sessions_retention_seconds  bigint NOT NULL,     -- closed accounting_session rows
    tacacs_retention_seconds    bigint NOT NULL,     -- tacacs_accounting
    updated_at                  timestamptz NOT NULL DEFAULT now()
);

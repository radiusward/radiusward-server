-- radiusward PostgreSQL sink, schema version 11: indexes for readers of a large history, so a list shows its newest
-- rows without sorting the whole range, at hundreds of millions of events. Measured on 10 million events and 2
-- million sessions (docs/operations/export.md#reading-a-large-history).
--
-- Events newest first, in the order they were committed. An event's position only grows, so the index takes each
-- insert at its end: about 11 % on the sink's insert time. Built on every day partition; on an upgrade, each existing
-- partition is locked against writes while its index is built (about 2 s per 10 million events), and the exporter
-- catches up afterwards.
CREATE INDEX accounting_event_position ON accounting_event (log_position);
-- Ended sessions newest first, and the purge of sessions kept long enough (stopped_at < ...); partial, so the open
-- sessions, updated by every Interim, are not in it.
CREATE INDEX accounting_session_stopped ON accounting_session (stopped_at DESC, session_key)
    WHERE stopped_at IS NOT NULL;
-- Sessions by when they started: the use of a month or a day.
CREATE INDEX accounting_session_started ON accounting_session (started_at);
-- Sessions by their device's MAC, as readers normalise it: hex digits only, lower case (84-63-B0-E4-B2-BA and
-- 84:63:b0:e4:b2:ba alike). A user's or a device's events are found through their sessions (session_key is indexed on
-- events), so events need no index of their own for it.
CREATE INDEX accounting_session_mac ON accounting_session
    ((lower(regexp_replace(calling_station_id, '[^0-9A-Fa-f]', '', 'g'))));

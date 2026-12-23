-- radiusward PostgreSQL sink, schema version 10: where a session's device connected, as its accounting said:
-- Called-Station-Id (an access point's MAC and the SSID; until now left out of both the columns and the JSON),
-- NAS-Port-Id (the switch port or line), NAS-Port-Type (Wireless-802.11 19, Ethernet 15, Virtual 5, ...) and the IPv6
-- prefixes (Framed-IPv6-Prefix, Delegated-IPv6-Prefix), on every event and on the session (its latest known values).
ALTER TABLE accounting_event
    ADD COLUMN called_station_id text,
    ADD COLUMN nas_port_id text,
    ADD COLUMN nas_port_type integer,
    ADD COLUMN framed_ipv6_prefix inet,
    ADD COLUMN delegated_ipv6_prefix inet;
ALTER TABLE accounting_session
    ADD COLUMN called_station_id text,
    ADD COLUMN nas_port_id text,
    ADD COLUMN nas_port_type integer,
    ADD COLUMN framed_ipv6_prefix inet,
    ADD COLUMN delegated_ipv6_prefix inet;
-- Open sessions newest first (a list of who is online), and by SSID: the SSID as readers take it from
-- Called-Station-Id, after an access point's MAC (A4-83-E7-00-11-22:staff, a4:83:e7:00:11:22:staff, a483e7001122:staff).
-- A reader that filters with this exact expression uses the index; partial, so only the open sessions are indexed.
CREATE INDEX accounting_session_online_started ON accounting_session (started_at DESC NULLS LAST, session_key)
    WHERE stopped_at IS NULL;
CREATE INDEX accounting_session_online_ssid ON accounting_session ((substring(called_station_id from
    '^(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|[0-9A-Fa-f]{12}):(.+)$')), started_at DESC NULLS LAST, session_key)
    WHERE stopped_at IS NULL;

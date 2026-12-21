-- The devices registered or blocked behind a NAS entry that tells them apart by MAC (ADR 0077, D2): written through
-- /nas-clients/{name}/devices, read by every RADIUS server at each config.sql.poll. A blocked MAC is answered nothing;
-- with nas.<name>.devices.unknown = refuse (a catch-all's catch-all.unknown) so is every MAC not registered here.
CREATE TABLE nas_device (
    nas text NOT NULL,
    mac text NOT NULL CHECK (mac ~ '^[0-9a-f]{12}$'),
    name text NOT NULL DEFAULT '',
    state text NOT NULL CHECK (state IN ('registered', 'blocked')),
    changed_at timestamptz NOT NULL DEFAULT now(),
    changed_by text NOT NULL DEFAULT '',
    PRIMARY KEY (nas, mac)
);

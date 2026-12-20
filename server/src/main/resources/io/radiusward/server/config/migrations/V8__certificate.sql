-- Certificates of the configuration database (ADR 0076): a server certificate's chain (PEM, the certificate first)
-- with its private key, sealed like the secrets of NAS entries (AES-256-GCM under config.secrets.key-file, bound to
-- the certificate's name); or a CA's certificates, which have no key.
CREATE SEQUENCE certificate_version;

CREATE TABLE certificate (
    name text PRIMARY KEY CHECK (name ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$'),
    kind text NOT NULL CHECK (kind IN ('server', 'ca')),
    pem text NOT NULL,
    key bytea,
    version bigint NOT NULL DEFAULT nextval('certificate_version'),
    changed_at timestamptz NOT NULL DEFAULT now(),
    changed_by text NOT NULL DEFAULT '',
    CHECK ((kind = 'server') = (key IS NOT NULL))
);

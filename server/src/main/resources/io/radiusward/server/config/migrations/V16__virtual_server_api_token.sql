-- A virtual server stored here may have its own API token (ADR 0074, V4c amended): sealed in
-- virtual_server_setting_secret like its other secrets, with the token a rotation replaced while its overlap lasts.
ALTER TABLE virtual_server_setting_secret DROP CONSTRAINT virtual_server_setting_secret_key_check;
ALTER TABLE virtual_server_setting_secret
    ADD CONSTRAINT virtual_server_setting_secret_key_check
    CHECK (key ~ '^(auth|proxy|home)\.[A-Za-z0-9._-]+$' OR key IN ('api.token', 'api.token.previous'));

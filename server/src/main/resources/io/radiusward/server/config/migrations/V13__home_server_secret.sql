-- A virtual server's home server secret (home.<id>.secret, ADR 0078) is a secret setting like an identity store's
-- password: sealed in virtual_server_setting_secret, never in the settings. The keys of that table were auth.* and
-- proxy.* only, though a virtual server's home servers are home.*.
ALTER TABLE virtual_server_setting_secret DROP CONSTRAINT virtual_server_setting_secret_key_check;
ALTER TABLE virtual_server_setting_secret
    ADD CONSTRAINT virtual_server_setting_secret_key_check CHECK (key ~ '^(auth|proxy|home)\.[A-Za-z0-9._-]+$');

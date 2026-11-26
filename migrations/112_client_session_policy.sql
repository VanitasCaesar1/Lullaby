-- Session policy is a setting of each OAuth client, not a list of client ids in code.
--
-- - `oauth_clients.native`: sessions this client creates last as an installed app's do (30 days
--   idle, 90 days in all) instead of a browser's (1 hour idle, 24 hours in all).
-- - `sessions.native`: the class recorded on the session when it is created, so a refresh, the
--   browser-cookie exchange and the cookie check read it from the row.
-- - `oauth_clients.rotate_refresh_tokens` now defaults to TRUE: a client created from here on
--   rotates its refresh token on every refresh unless it is set otherwise. Existing rows keep
--   their value.
--
-- Rollback: ALTER TABLE sessions DROP COLUMN native;
--           ALTER TABLE oauth_clients DROP COLUMN native;
--           ALTER TABLE oauth_clients ALTER COLUMN rotate_refresh_tokens SET DEFAULT FALSE;
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS native BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE oauth_clients ALTER COLUMN rotate_refresh_tokens SET DEFAULT TRUE;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS native BOOLEAN NOT NULL DEFAULT FALSE;

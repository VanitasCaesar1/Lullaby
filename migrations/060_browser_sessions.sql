-- Browser sessions for the Treato ID web app (docs/designs/console-access.md, Phase 1).
--
-- A browser holds an opaque `__Host-` cookie whose SHA-256 is stored here, on the same `sessions`
-- row every other client uses, so listing, revocation, suspension and the idle and absolute
-- lifetimes (migration 044) apply unchanged. The exchange that creates it also stores the
-- assurance of the sign-in (`amr`, `acr`, `auth_time`), which a cookie request has no token to
-- carry. All columns are nullable: an existing session is not a browser session.
--
-- Rollback note: roll the code back first (old code ignores the columns; a browser session's
-- refresh_token_hash is a discarded value no old path can use), then
--   DROP INDEX IF EXISTS idx_sessions_browser_secret_hash;
--   ALTER TABLE sessions DROP COLUMN browser_secret_hash, DROP COLUMN auth_amr,
--       DROP COLUMN auth_acr, DROP COLUMN auth_time;

ALTER TABLE sessions
    ADD COLUMN browser_secret_hash TEXT,
    ADD COLUMN auth_amr TEXT[],
    ADD COLUMN auth_acr TEXT,
    ADD COLUMN auth_time TIMESTAMPTZ;

CREATE UNIQUE INDEX idx_sessions_browser_secret_hash
    ON sessions (browser_secret_hash) WHERE browser_secret_hash IS NOT NULL;

-- Migration 057: indexes for the console analytics queries (Wave 2, `GET /admin/analytics/*`).
--
-- Every analytics query reads a bounded date range, so each needs an index on the time column:
--   users (created_at)           daily sign-ups, and the account total before a range
--   login_attempts (timestamp, user_id) WHERE success AND user_id IS NOT NULL
--                                daily and monthly active users: an index-only scan of the
--                                successful sign-ins in the range, without reading the failures
--   users (id) WHERE totp_enabled   the accounts with an authenticator app, for MFA adoption
-- Sign-ins by method read `login_attempts (timestamp)`, which migration 002 already has. The
-- passkeys of an account are found through `idx_passkeys_user_id` (024) and the TOTP enrolment
-- dates through `idx_audit_key` (027).
--
-- Plain CREATE INDEX, because sqlx runs the file in a transaction: each takes a short write lock
-- on its table while it builds. `login_attempts` is trimmed by the retention job, so it stays
-- small.
--
-- ROLLBACK (manual; migrations are append-only):
--   DROP INDEX idx_users_created_at;
--   DROP INDEX idx_login_attempts_success_ts;
--   DROP INDEX idx_users_totp_enabled;
--   (then remove 057 from _sqlx_migrations)

CREATE INDEX IF NOT EXISTS idx_users_created_at ON users (created_at);

CREATE INDEX IF NOT EXISTS idx_login_attempts_success_ts
    ON login_attempts (timestamp, user_id)
    WHERE success AND user_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_users_totp_enabled ON users (id) WHERE totp_enabled;

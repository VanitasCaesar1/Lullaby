-- Migration 040: the country a sign-in came from, for adaptive MFA.
--
-- `login_attempts.country` (001) holds a display name and nothing has ever written it. Adaptive
-- MFA (`sign_in_experience.mfa.adaptive`: new country, geo-velocity) compares ISO 3166-1 alpha-2
-- codes, so this adds `country_code`, written at record time from the GeoIP lookup. It stays
-- NULL for rows written before this migration, for sign-ins with no GeoIP database, and for
-- failed attempts. A NULL is "unknown": it never counts as a country and never triggers a prompt.
--
-- The index serves the two adaptive queries (`AuditStore::successful_countries_since` and
-- `AuditStore::last_successful`): successful rows of one user, newest first. It is a plain
-- CREATE INDEX because sqlx runs the file in a transaction; `login_attempts` is trimmed by the
-- retention job, so the build takes a short write lock, not a long one.
--
-- ROLLBACK (manual; migrations are append-only):
--   DROP INDEX idx_login_attempts_user_success_ts;
--   ALTER TABLE login_attempts DROP COLUMN country_code;
--   (then remove 040 from _sqlx_migrations)

ALTER TABLE login_attempts ADD COLUMN IF NOT EXISTS country_code TEXT;

CREATE INDEX IF NOT EXISTS idx_login_attempts_user_success_ts
    ON login_attempts (user_id, success, timestamp DESC);

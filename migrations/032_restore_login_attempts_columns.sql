-- Restore the login_attempts columns that migration 012 added and then dropped.
--
-- 012 was written for a tool that splits "+migrate Up" and "+migrate Down"
-- sections. sqlx::migrate! runs the whole file as one script, so the Down
-- section executed immediately after the Up section and removed
-- login_method, client_id, app_source and their indexes. Every login since
-- then has failed to write its history row (the error was swallowed by the
-- caller). This migration puts the columns and indexes back, idempotently,
-- and must never carry a Down section.
--
-- Rollback: ALTER TABLE login_attempts DROP COLUMN login_method, client_id,
-- app_source (and drop the three indexes). Only do that if login history is
-- being abandoned; nothing else depends on them.

ALTER TABLE login_attempts ADD COLUMN IF NOT EXISTS login_method TEXT;
ALTER TABLE login_attempts ADD COLUMN IF NOT EXISTS client_id TEXT;
ALTER TABLE login_attempts ADD COLUMN IF NOT EXISTS app_source TEXT;

CREATE INDEX IF NOT EXISTS idx_login_attempts_login_method
    ON login_attempts (login_method) WHERE login_method IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_login_attempts_app_source
    ON login_attempts (app_source) WHERE app_source IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_login_attempts_failed
    ON login_attempts (user_id, success, timestamp) WHERE success = false;
